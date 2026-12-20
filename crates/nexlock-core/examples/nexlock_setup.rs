//! Local maintenance helper for NEXLOCK (not shipped with the desktop app).
//!
//! Lets a developer or administrator inspect non-secret local status and seed
//! the SMTP configuration into the encrypted local vault without opening the
//! UI. Secrets are read only from environment variables and are never printed.
//!
//! Usage:
//!   cargo run -p nexlock-core --example nexlock_setup -- info
//!   cargo run -p nexlock-core --example nexlock_setup -- smtp-status
//!   cargo run -p nexlock-core --example nexlock_setup -- seed-smtp
//!       (reads NEXLOCK_SMTP_HOST, NEXLOCK_SMTP_PORT, NEXLOCK_SMTP_TLS,
//!        NEXLOCK_SMTP_USERNAME, NEXLOCK_SMTP_PASSWORD, NEXLOCK_SMTP_FROM,
//!        NEXLOCK_SMTP_SENDER_NAME from the environment)
//!   cargo run -p nexlock-core --example nexlock_setup -- test-email
//!
//! `nexlock_setup` operates on the same local data directory as the desktop
//! app (`%LOCALAPPDATA%\NEXLOCK` by default, or `NEXLOCK_DATA_DIR`).

use nexlock_core::database::models::SmtpSettingsInput;
use nexlock_core::database::repositories as repo;
use nexlock_core::email::smtp;
use nexlock_core::services::email_service;
use nexlock_core::util;
use nexlock_core::Core;

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn cmd_info(core: &Core) {
    let conn = core.db.lock();
    let user = repo::get_user(&conn).ok().flatten();
    let version = nexlock_core::database::migrations::schema_version(&conn);
    let queued: i64 = conn
        .query_row("SELECT COUNT(*) FROM sync_events WHERE status <> 'synced'", [], |r| r.get(0))
        .unwrap_or(0);
    println!("data_dir={}", core.data_dir.display());
    println!("schema_version={version}");
    println!(
        "account={}",
        match &user {
            Some(u) => format!("present (email_verified={})", u.email_verified),
            None => "none".to_string(),
        }
    );
    println!("pending_sync_events={queued}");
}

fn cmd_smtp_status(core: &Core) {
    let ps = smtp::public_smtp_settings(core);
    println!("configured={}", ps.configured);
    println!("source={}", ps.source);
    println!("host={}", ps.host);
    println!("port={}", ps.port);
    println!("tls_mode={}", ps.tls_mode);
    println!("username={}", ps.username);
    println!("sender_email={}", ps.sender_email);
    println!("sender_name={}", ps.sender_name);
    println!("password_configured={}", ps.password_configured);
}

fn cmd_seed_smtp(core: &Core) -> Result<(), String> {
    let host = env("NEXLOCK_SMTP_HOST").ok_or("NEXLOCK_SMTP_HOST is required")?;
    let username = env("NEXLOCK_SMTP_USERNAME").ok_or("NEXLOCK_SMTP_USERNAME is required")?;
    let password = env("NEXLOCK_SMTP_PASSWORD").ok_or("NEXLOCK_SMTP_PASSWORD is required")?;
    let sender_email = env("NEXLOCK_SMTP_FROM").unwrap_or_else(|| username.clone());
    let sender_name = env("NEXLOCK_SMTP_SENDER_NAME").unwrap_or_else(|| "NEXLOCK".into());
    let tls_mode = env("NEXLOCK_SMTP_TLS").unwrap_or_else(|| "tls".into());
    let port: i64 = env("NEXLOCK_SMTP_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(465);
    let input = SmtpSettingsInput {
        host,
        port,
        tls_mode,
        username,
        password: Some(password),
        sender_email,
        sender_name,
    };
    let saved = smtp::save_smtp_settings(core, &input).map_err(|e| e.to_string())?;
    println!("smtp_saved=true");
    println!("configured={}", saved.configured);
    println!("host={}:{}", saved.host, saved.port);
    println!("tls_mode={}", saved.tls_mode);
    println!("password_configured={}", saved.password_configured);
    Ok(())
}

fn cmd_test_email(core: &Core) -> Result<(), String> {
    let user_id = {
        let conn = core.db.lock();
        repo::get_user(&conn)
            .map_err(|e| e.to_string())?
            .map(|u| u.id)
            .ok_or("No local NEXLOCK account exists yet. Complete registration first.")?
    };
    match email_service::send_test_email(core, user_id) {
        Ok(out) => {
            println!("sent={}", out.sent);
            if let Some(err) = out.error {
                println!("error={err}");
            }
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

fn main() {
    // Load a local `.env` from the current directory or a parent (for example
    // the workspace root `NEXLOCK/.env`, which is gitignored). If the helper
    // was started from an unrelated working directory, also look in the
    // project ancestors of the executable (`NEXLOCK/.env`). Variables that
    // already exist in the process environment always take precedence.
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

    let command = std::env::args().nth(1).unwrap_or_else(|| "info".to_string());
    let data_dir = util::data_dir();
    let core = match Core::open(&data_dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Could not open the NEXLOCK data directory: {e}");
            std::process::exit(1);
        }
    };
    let result: Result<(), String> = match command.as_str() {
        "info" => {
            cmd_info(&core);
            Ok(())
        }
        "smtp-status" => {
            cmd_smtp_status(&core);
            Ok(())
        }
        "seed-smtp" => cmd_seed_smtp(&core),
        "test-email" => cmd_test_email(&core),
        other => Err(format!(
            "Unknown command '{other}'. Use one of: info, smtp-status, seed-smtp, test-email"
        )),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
