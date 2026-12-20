//! Development helper: remove test accounts created by the live integration
//! tests and smoke tests from the configured database.
//!
//! Deletes cloud accounts whose email matches `nexlock-live-%@example.com` or
//! `nexlock-e2e-%@example.com`. Child rows (tokens, settings, sync_events, ...)
//! are removed by `ON DELETE CASCADE`. Real accounts are never touched.
//!
//! Usage (uses the same runtime environment as the server):
//!   cd cloud
//!   cargo run --release --example prune_test_users
//!
//! Requires `DATABASE_URL` and no other secrets. The URL is never printed.

use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let raw = match std::env::var("DATABASE_URL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            eprintln!("DATABASE_URL is not set.");
            std::process::exit(2);
        }
    };
    // Strip channel_binding and add sslmode=require for remote hosts (same rules as the server).
    let mut url = raw.trim().to_string();
    if let Some((base, query)) = url.clone().split_once('?') {
        let kept: Vec<&str> = query
            .split('&')
            .filter(|p| !p.is_empty() && !p.to_ascii_lowercase().starts_with("channel_binding="))
            .collect();
        url = if kept.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", kept.join("&"))
        };
    }
    let lower = url.to_ascii_lowercase();
    let is_local = lower.contains("@localhost") || lower.contains("@127.0.0.1");
    if !is_local && !lower.contains("sslmode=") {
        url.push_str(if url.contains('?') { "&sslmode=require" } else { "?sslmode=require" });
    }

    let pool = match PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(15))
        .connect(&url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Could not connect to the database: {e}");
            std::process::exit(1);
        }
    };

    let result = sqlx::query(
        "DELETE FROM users WHERE email LIKE 'nexlock-live-%@example.com' OR email LIKE 'nexlock-e2e-%@example.com'",
    )
    .execute(&pool)
    .await;

    match result {
        Ok(done) => println!("removed_test_users={}", done.rows_affected()),
        Err(e) => {
            eprintln!("Could not remove test users: {e}");
            std::process::exit(1);
        }
    }
}
