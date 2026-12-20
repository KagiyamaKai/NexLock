//! NEXLOCK cloud backend (optional).
//!
//! A small HTTPS/JSON service that sits between the NEXLOCK desktop app and
//! Neon PostgreSQL. The desktop app never talks to PostgreSQL directly and
//! never contains database credentials; this service is the only component
//! that reads `DATABASE_URL`.
//!
//! Routes:
//!   GET  /health
//!   POST /v1/auth/register  { email, password }
//!   POST /v1/auth/login     { email, password }
//!   POST /v1/auth/refresh   { refreshToken }
//!   POST /v1/sync/push      { deviceId, events: [...] }      (Bearer access token)
//!   POST /v1/sync/pull      { deviceId, afterSequence, limit } (Bearer access token)
//!
//! All request/response bodies are camelCase JSON to match the desktop sync
//! client in `crates/nexlock-core/src/services/cloud_sync_service.rs`.
//!
//! Environment variables (never commit real values):
//!   DATABASE_URL          PostgreSQL connection string, e.g.
//!                         postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=require
//!   CLOUD_TOKEN_SECRET    random secret, at least 32 characters, used to sign tokens
//!   CLOUD_BIND_ADDR       optional, default 127.0.0.1:8787
//!   CLOUD_ACCESS_TTL_SECONDS   optional, default 3600
//!   CLOUD_REFRESH_TTL_SECONDS  optional, default 2592000 (30 days)

mod auth;
mod error;
mod sync;
mod tokens;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

// `tower` is used only to keep the dependency surface explicit for middleware.
#[allow(unused_imports)]
use tower as _;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use crate::tokens::TokenKeys;

#[derive(Clone)]
pub struct Config {
    pub access_ttl_secs: i64,
    pub refresh_ttl_secs: i64,
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub keys: Arc<TokenKeys>,
    pub config: Arc<Config>,
}

const MIN_TOKEN_SECRET_LEN: usize = 32;

/// Remove query parameters that sqlx does not understand (for example Neon's
/// `channel_binding=require`), and make sure TLS is required for remote hosts.
/// This never prints or logs the URL.
pub fn prepare_database_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DATABASE_URL is not set.".into());
    }
    let (base, query) = match trimmed.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (trimmed, None),
    };
    let mut kept: Vec<String> = Vec::new();
    let mut has_sslmode = false;
    if let Some(q) = query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            match key.as_str() {
                "channel_binding" => continue,
                "sslmode" => {
                    has_sslmode = true;
                    kept.push(pair.to_string());
                }
                _ => kept.push(pair.to_string()),
            }
        }
    }
    let host_part = base.rsplit('@').next().unwrap_or(base).to_ascii_lowercase();
    let is_local = host_part.starts_with("localhost")
        || host_part.starts_with("127.0.0.1")
        || host_part.starts_with("[::1]");
    if !has_sslmode && !is_local {
        kept.push("sslmode=require".to_string());
    }
    if kept.is_empty() {
        Ok(base.to_string())
    } else {
        Ok(format!("{base}?{}", kept.join("&")))
    }
}

fn env_i64(name: &str, default: i64, min: i64, max: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|v| v.clamp(min, max))
        .unwrap_or(default)
}

fn load_config() -> Result<(String, Vec<u8>, SocketAddr, Config), String> {
    let database_url = std::env::var("DATABASE_URL").map_err(|_| {
        "DATABASE_URL is not set. Export the Neon connection string in your environment before starting the server.".to_string()
    })?;
    let database_url = prepare_database_url(&database_url)?;

    let secret = std::env::var("CLOUD_TOKEN_SECRET").map_err(|_| {
        "CLOUD_TOKEN_SECRET is not set. Provide a random secret of at least 32 characters.".to_string()
    })?;
    let secret = secret.trim().to_string();
    if secret.len() < MIN_TOKEN_SECRET_LEN {
        return Err(format!(
            "CLOUD_TOKEN_SECRET must be at least {MIN_TOKEN_SECRET_LEN} characters long."
        ));
    }

    let bind = std::env::var("CLOUD_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| format!("CLOUD_BIND_ADDR must be a host:port socket address (got {bind:?})."))?;

    let config = Config {
        access_ttl_secs: env_i64("CLOUD_ACCESS_TTL_SECONDS", 3600, 60, 86_400),
        refresh_ttl_secs: env_i64("CLOUD_REFRESH_TTL_SECONDS", 30 * 24 * 3600, 300, 365 * 24 * 3600),
    };
    Ok((database_url, secret.into_bytes(), addr, config))
}

async fn connect_with_retry(database_url: &str) -> Result<PgPool, String> {
    let mut last_err = String::new();
    for attempt in 1..=5u32 {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(15))
            .idle_timeout(Duration::from_secs(300))
            .max_lifetime(Duration::from_secs(1800))
            .connect(database_url)
            .await;
        match pool {
            Ok(pool) => return Ok(pool),
            Err(e) => {
                // Only the database error message is logged; the URL is never printed.
                last_err = e.to_string();
                tracing::warn!("database connection attempt {attempt} failed: {last_err}");
                if attempt < 5 {
                    let backoff = Duration::from_secs(1 << attempt).min(Duration::from_secs(8));
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
    Err(format!(
        "Could not connect to PostgreSQL after several attempts: {last_err}"
    ))
}

async fn health(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let db_ok = tokio::time::timeout(
        Duration::from_secs(8),
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    if db_ok {
        (
            StatusCode::OK,
            Json(json!({ "status": "ok", "service": "nexlock-cloud", "database": "ok" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "service": "nexlock-cloud",
                "database": "unreachable",
                "error": "The cloud database is temporarily unavailable. The desktop app keeps working offline."
            })),
        )
    }
}

async fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "Endpoint not found." })),
    )
}

fn api_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/auth/register", post(auth::register))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/auth/refresh", post(auth::refresh))
        .route("/v1/sync/push", post(sync::push))
        .route("/v1/sync/pull", post(sync::pull))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn(add_security_headers))
        .with_state(state)
}

async fn add_security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

#[tokio::main]
async fn main() {
    // Load `.env` from the working directory (or a parent). If the binary was
    // started from an unrelated working directory, also try the project
    // ancestors of the executable (cloud/.env, ../.env). Real environment
    // variables always take precedence; dotenvy never overrides them.
    let _ = dotenvy::dotenv();
    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1).take(6) {
            let candidate = dir.join(".env");
            if candidate.is_file() {
                let _ = dotenvy::from_path(&candidate);
                break;
            }
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let (database_url, secret, addr, config) = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nexlock-cloud: configuration error: {e}");
            std::process::exit(2);
        }
    };

    let pool = match connect_with_retry(&database_url).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nexlock-cloud: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = sqlx::migrate!("./migrations").run(&pool).await {
        eprintln!("nexlock-cloud: database migration failed: {e}");
        std::process::exit(1);
    }

    let state = AppState {
        db: pool.clone(),
        keys: Arc::new(TokenKeys::from_secret(&secret)),
        config: Arc::new(config),
    };

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("nexlock-cloud: could not bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!("nexlock-cloud listening on http://{addr} (health: /health)");

    let app = api_router(state);
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down");
        })
        .await
    {
        eprintln!("nexlock-cloud: server error: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_url_cleanup() {
        let out = prepare_database_url(
            "postgresql://u:p@ep-x-pooler.c-5.ap-southeast-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require",
        )
        .unwrap();
        assert_eq!(
            out,
            "postgresql://u:p@ep-x-pooler.c-5.ap-southeast-1.aws.neon.tech/neondb?sslmode=require"
        );
        let out = prepare_database_url("postgresql://u:p@remote.example/db").unwrap();
        assert_eq!(out, "postgresql://u:p@remote.example/db?sslmode=require");
        let out = prepare_database_url("postgres://postgres:pw@localhost:5432/nexlock").unwrap();
        assert_eq!(out, "postgres://postgres:pw@localhost:5432/nexlock");
        assert!(prepare_database_url("   ").is_err());
    }

    #[test]
    fn env_defaults_and_clamps() {
        std::env::remove_var("NEXLOCK_TEST_TTL_UNUSED");
        assert_eq!(env_i64("NEXLOCK_TEST_TTL_UNUSED", 3600, 60, 86400), 3600);
    }
}
