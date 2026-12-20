//! Cloud account authentication endpoints.
//!
//! The cloud account is separate from the local NEXLOCK master password. It
//! exists only to scope sync data to a user. Passwords are hashed with
//! Argon2id (same parameters as the desktop app) and never stored or logged in
//! plaintext. Tokens are stateless HMAC-SHA256 signed tokens (see tokens.rs).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::tokens::Claims;
use crate::AppState;

pub const MAX_EMAIL_LEN: usize = 254;
pub const MIN_PASSWORD_LEN: usize = 10;
pub const MAX_PASSWORD_LEN: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialsBody {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthResponse {
    pub user_id: String,
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_seconds: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshBody {
    pub refresh_token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshResponse {
    pub access_token: String,
    pub expires_in_seconds: i64,
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Trim and lowercase an email address and perform basic structural checks.
pub fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();
    if email.is_empty() || email.len() > MAX_EMAIL_LEN {
        return Err(ApiError::bad_request("Enter a valid email address."));
    }
    if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::bad_request("Enter a valid email address."));
    }
    let mut parts = email.split('@');
    let (local, domain) = match (parts.next(), parts.next(), parts.next()) {
        (Some(l), Some(d), None) => (l, d),
        _ => return Err(ApiError::bad_request("Enter a valid email address.")),
    };
    if local.is_empty()
        || domain.len() < 3
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(ApiError::bad_request("Enter a valid email address."));
    }
    if !email.is_ascii() {
        return Err(ApiError::bad_request(
            "Use an email address with ASCII characters only.",
        ));
    }
    Ok(email)
}

pub fn validate_password(password: &str) -> Result<(), ApiError> {
    let count = password.chars().count();
    if count < MIN_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "The cloud account password must be at least {MIN_PASSWORD_LEN} characters."
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "The cloud account password must be at most {MAX_PASSWORD_LEN} characters."
        )));
    }
    if password.trim().len() < MIN_PASSWORD_LEN {
        return Err(ApiError::bad_request(
            "The cloud account password cannot be mostly spaces.",
        ));
    }
    Ok(())
}

/// Argon2id v19, m=19456 KiB, t=2, p=1 (same work factor as the desktop app).
fn argon2() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, Some(32)).expect("static argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    match PasswordHash::new(stored_hash) {
        Ok(parsed) => argon2()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// A fixed valid hash used to equalize timing when the account does not exist.
static DUMMY_HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static DUMMY_COUNTER: AtomicU64 = AtomicU64::new(0);

fn dummy_verify(password: &str) {
    let hash = DUMMY_HASH.get_or_init(|| {
        // Computed lazily; never matches any real password.
        hash_password("dummy-password-for-timing-only").unwrap_or_default()
    });
    if !hash.is_empty() {
        let _ = verify_password(password, hash);
    }
}

/// Issue a fresh access + refresh token pair for a user.
fn issue_tokens(state: &AppState, user_id: &str, email: &str) -> Result<(String, String), ApiError> {
    let now = now_secs();
    let access_claims = Claims {
        sub: user_id.to_string(),
        email: email.to_string(),
        typ: "access".into(),
        iat: now,
        exp: now + state.config.access_ttl_secs,
        jti: Uuid::new_v4().to_string(),
    };
    let refresh_claims = Claims {
        sub: user_id.to_string(),
        email: email.to_string(),
        typ: "refresh".into(),
        iat: now,
        exp: now + state.config.refresh_ttl_secs,
        jti: Uuid::new_v4().to_string(),
    };
    let access = state
        .keys
        .sign(&access_claims)
        .map_err(|e| ApiError::internal("sign access token", e))?;
    let refresh = state
        .keys
        .sign(&refresh_claims)
        .map_err(|e| ApiError::internal("sign refresh token", e))?;
    Ok((access, refresh))
}

pub async fn register(
    State(state): State<AppState>,
    Json(body): Json<CredentialsBody>,
) -> Result<(StatusCode, Json<AuthResponse>), ApiError> {
    let email = normalize_email(&body.email)?;
    validate_password(&body.password)?;
    let password = body.password;

    let password_hash = run_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::internal("hash cloud password", e))?
        .map_err(|e| ApiError::internal("hash cloud password", e))?;

    let row: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO users (email, password_hash) VALUES ($1, $2)
         ON CONFLICT (lower(email)) DO NOTHING
         RETURNING id",
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| ApiError::internal("register user", e))?;

    let Some((id,)) = row else {
        return Err(ApiError::conflict(
            "A cloud account with this email already exists. Sign in instead.",
        ));
    };

    let user_id = id.to_string();
    let (access_token, refresh_token) = issue_tokens(&state, &user_id, &email)?;
    tracing::info!("cloud account registered: user={user_id}");
    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            user_id,
            email,
            access_token,
            refresh_token,
            expires_in_seconds: state.config.access_ttl_secs,
        }),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    Json(body): Json<CredentialsBody>,
) -> Result<Json<AuthResponse>, ApiError> {
    // Do not reveal whether the email exists.
    let invalid = || ApiError::unauthorized("Invalid email or password.");
    let email = match normalize_email(&body.email) {
        Ok(e) => e,
        Err(_) => {
            let password = body.password;
            let _ = run_blocking(move || {
                dummy_verify(&password);
            })
            .await;
            return Err(invalid());
        }
    };
    let password = body.password;

    let row: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE lower(email) = lower($1)")
            .bind(&email)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| ApiError::internal("login lookup", e))?;

    let Some((id, hash)) = row else {
        let _ = run_blocking(move || dummy_verify(&password)).await;
        return Err(invalid());
    };

    let ok = run_blocking(move || verify_password(&password, &hash))
        .await
        .map_err(|e| ApiError::internal("verify cloud password", e))?;
    if !ok {
        DUMMY_COUNTER.fetch_add(1, Ordering::Relaxed);
        return Err(invalid());
    }

    let user_id = id.to_string();
    let (access_token, refresh_token) = issue_tokens(&state, &user_id, &email)?;
    Ok(Json(AuthResponse {
        user_id,
        email,
        access_token,
        refresh_token,
        expires_in_seconds: state.config.access_ttl_secs,
    }))
}

pub async fn refresh(
    State(state): State<AppState>,
    Json(body): Json<RefreshBody>,
) -> Result<Json<RefreshResponse>, ApiError> {
    let claims = state
        .keys
        .verify(&body.refresh_token, "refresh", now_secs())
        .map_err(|_| ApiError::unauthorized("The cloud session has expired. Sign in again."))?;
    let user_uuid = Uuid::parse_str(&claims.sub)
        .map_err(|_| ApiError::unauthorized("The cloud session is invalid. Sign in again."))?;
    let row: Option<(String,)> = sqlx::query_as("SELECT email FROM users WHERE id = $1")
        .bind(user_uuid)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::internal("refresh lookup", e))?;
    let Some((email,)) = row else {
        return Err(ApiError::unauthorized(
            "The cloud account no longer exists. Sign in again.",
        ));
    };
    let now = now_secs();
    let access_claims = Claims {
        sub: user_uuid.to_string(),
        email,
        typ: "access".into(),
        iat: now,
        exp: now + state.config.access_ttl_secs,
        jti: Uuid::new_v4().to_string(),
    };
    let access_token = state
        .keys
        .sign(&access_claims)
        .map_err(|e| ApiError::internal("sign access token", e))?;
    Ok(Json(RefreshResponse {
        access_token,
        expires_in_seconds: state.config.access_ttl_secs,
    }))
}

/// Extract and verify the bearer access token from request headers.
pub fn require_access(state: &AppState, headers: &HeaderMap) -> Result<Claims, ApiError> {
    let header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("Missing authorization header."))?;
    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::unauthorized("Invalid authorization header."))?;
    state
        .keys
        .verify(token, "access", now_secs())
        .map_err(|_| ApiError::unauthorized("The cloud session has expired. Sign in again."))
}

/// Run CPU-heavy work (Argon2) off the async executor.
pub async fn run_blocking<F, T>(f: F) -> Result<T, tokio::task::JoinError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation() {
        assert_eq!(normalize_email("  User@Example.COM ").unwrap(), "user@example.com");
        assert!(normalize_email("not-an-email").is_err());
        assert!(normalize_email("a@b").is_err());
        assert!(normalize_email("a b@example.com").is_err());
        assert!(normalize_email("@example.com").is_err());
        assert!(normalize_email("a@example.com@evil.com").is_err());
        assert!(normalize_email("a@exa\nmple.com").is_err());
        // Surrounding whitespace/newlines are trimmed like a pasted value.
        assert_eq!(normalize_email("a@example.com\n").unwrap(), "a@example.com");
    }

    #[test]
    fn password_policy() {
        assert!(validate_password("short").is_err());
        assert!(validate_password("          ").is_err());
        assert!(validate_password("Tr4il!Blazer#92x").is_ok());
        assert!(validate_password(&"x".repeat(300)).is_err());
    }

    #[test]
    fn hash_and_verify() {
        let hash = hash_password("Tr4il!Blazer#92x").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("Tr4il!Blazer#92x", &hash));
        assert!(!verify_password("wrong-password-123", &hash));
        assert!(!verify_password("anything", "not-a-hash"));
    }
}
