use std::time::Duration;

use lettre::message::{Attachment, Mailbox, MultiPart};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::database::repositories as repo;
use crate::database::models::{SmtpSettingsInput, SmtpSettingsPublic};
use crate::errors::{AppError, AppResult};
use crate::util::validate_email;
use crate::Core;

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    /// `tls` (implicit TLS, typically 465) or `starttls` (typically 587).
    pub tls_mode: String,
    pub username: String,
    pub password: String,
    pub sender_email: String,
    pub sender_name: String,
    /// `custom` (saved in the local database) or `environment`.
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct EmailSendOutcome {
    pub sent: bool,
    pub error: Option<String>,
}

fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn validate_tls_mode(mode: &str) -> AppResult<String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "tls" | "ssl" | "implicit" => Ok("tls".into()),
        "starttls" => Ok("starttls".into()),
        _ => Err(AppError::Validation("TLS mode must be 'tls' (implicit TLS) or 'starttls'.".into())),
    }
}

fn validate_port(port: i64) -> AppResult<u16> {
    if !(1..=65535).contains(&port) {
        return Err(AppError::Validation("SMTP port must be between 1 and 65535.".into()));
    }
    Ok(port as u16)
}

fn validate_host(host: &str) -> AppResult<String> {
    let h = host.trim();
    if h.is_empty() || h.len() > 253 || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::Validation("Enter a valid SMTP server host name.".into()));
    }
    Ok(h.to_string())
}

fn sanitize_smtp_error(err: &str) -> String {
    // SMTP errors never contain the password, but keep messages short and single-line.
    let cleaned: String = err.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.len() > 280 {
        format!("{}...", &cleaned[..280])
    } else {
        cleaned
    }
}

fn env_config() -> Option<SmtpConfig> {
    let host = env_var("NEXLOCK_SMTP_HOST")?;
    let username = env_var("NEXLOCK_SMTP_USERNAME")?;
    let password = env_var("NEXLOCK_SMTP_PASSWORD")?;
    let sender_email = env_var("NEXLOCK_SMTP_SENDER_EMAIL")
        .or_else(|| env_var("NEXLOCK_SMTP_FROM"))
        .unwrap_or_else(|| username.clone());
    let tls_mode = env_var("NEXLOCK_SMTP_TLS")
        .map(|m| validate_tls_mode(&m).unwrap_or_else(|_| "tls".into()))
        .unwrap_or_else(|| "tls".into());
    let port = env_var("NEXLOCK_SMTP_PORT")
        .and_then(|p| p.parse::<i64>().ok())
        .and_then(|p| validate_port(p).ok())
        .unwrap_or(if tls_mode == "tls" { 465 } else { 587 });
    Some(SmtpConfig {
        host,
        port,
        tls_mode,
        username,
        password,
        sender_email,
        sender_name: env_var("NEXLOCK_SMTP_SENDER_NAME").unwrap_or_else(|| "NEXLOCK".into()),
        source: "environment".into(),
    })
}

/// Resolve the effective SMTP configuration (database first, environment fallback).
pub fn load_smtp_config(core: &Core) -> Option<SmtpConfig> {
    let conn = core.db.lock();
    let host = repo::get_string(&conn, "smtp_host", "");
    if !host.is_empty() {
        let password = repo::get_raw(&conn, "smtp_password_enc")
            .ok()
            .flatten()
            .and_then(|b64| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).ok())
            .and_then(|blob| core.vault.decrypt(&blob).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let tls_mode = repo::get_string(&conn, "smtp_tls_mode", "tls");
        let port = repo::get_i64(&conn, "smtp_port", if tls_mode == "tls" { 465 } else { 587 }).clamp(1, 65535) as u16;
        let username = repo::get_string(&conn, "smtp_username", "");
        let sender_email = repo::get_string(&conn, "smtp_sender_email", "");
        let sender_name = repo::get_string(&conn, "smtp_sender_name", "NEXLOCK");
        if !username.is_empty() && !sender_email.is_empty() {
            if let Some(password) = password {
                return Some(SmtpConfig {
                    host,
                    port,
                    tls_mode: if tls_mode == "starttls" { "starttls".into() } else { "tls".into() },
                    username,
                    password,
                    sender_email,
                    sender_name: if sender_name.is_empty() { "NEXLOCK".into() } else { sender_name },
                    source: "custom".into(),
                });
            }
        }
    }
    drop(conn);
    env_config()
}

pub fn smtp_configured(core: &Core) -> bool {
    load_smtp_config(core).is_some()
}

pub fn smtp_skipped(core: &Core) -> bool {
    let conn = core.db.lock();
    repo::get_bool(&conn, "smtp_skipped", false)
}

pub fn set_smtp_skipped(core: &Core, skipped: bool) -> AppResult<()> {
    let conn = core.db.lock();
    repo::set_bool(&conn, "smtp_skipped", skipped)?;
    Ok(())
}

/// True only during onboarding before a verified account with SMTP exists.
/// Prevents unauthenticated callers from overwriting SMTP on an active account.
pub fn can_configure_smtp_onboarding(core: &Core) -> bool {
    let conn = core.db.lock();
    let user = repo::get_user(&conn).ok().flatten();
    drop(conn);
    match user {
        None => true,
        Some(u) => !u.email_verified && !smtp_configured(core),
    }
}

/// True only when onboarding is allowed to view/save/test SMTP without a session.
pub fn can_manage_smtp_onboarding(core: &Core) -> bool {
    let conn = core.db.lock();
    let user = repo::get_user(&conn).ok().flatten();
    drop(conn);
    match user {
        None => true,
        Some(u) => !u.email_verified,
    }
}

pub fn public_smtp_settings(core: &Core) -> SmtpSettingsPublic {
    let conn = core.db.lock();
    let db_host = repo::get_string(&conn, "smtp_host", "");
    if !db_host.is_empty() {
        let password_configured = repo::get_raw(&conn, "smtp_password_enc").ok().flatten().is_some();
        let tls_mode = repo::get_string(&conn, "smtp_tls_mode", "tls");
        let port = repo::get_i64(&conn, "smtp_port", if tls_mode == "tls" { 465 } else { 587 });
        let username = repo::get_string(&conn, "smtp_username", "");
        let sender_email = repo::get_string(&conn, "smtp_sender_email", "");
        let sender_name = repo::get_string(&conn, "smtp_sender_name", "NEXLOCK");
        return SmtpSettingsPublic {
            host: db_host,
            port,
            tls_mode,
            username,
            sender_email,
            sender_name,
            password_configured,
            configured: password_configured,
            source: "custom".into(),
        };
    }
    drop(conn);
    if let Some(cfg) = env_config() {
        return SmtpSettingsPublic {
            host: cfg.host,
            port: cfg.port as i64,
            tls_mode: cfg.tls_mode,
            username: cfg.username,
            sender_email: cfg.sender_email,
            sender_name: cfg.sender_name,
            password_configured: true,
            configured: true,
            source: "environment".into(),
        };
    }
    SmtpSettingsPublic {
        host: String::new(),
        port: 465,
        tls_mode: "tls".into(),
        username: String::new(),
        sender_email: String::new(),
        sender_name: "NEXLOCK".into(),
        password_configured: false,
        configured: false,
        source: "none".into(),
    }
}

/// Validate and store SMTP settings. An empty/absent password keeps the
/// previously stored password (write-only field in the UI).
pub fn save_smtp_settings(core: &Core, input: &SmtpSettingsInput) -> AppResult<SmtpSettingsPublic> {
    let host = validate_host(&input.host)?;
    let port = validate_port(input.port)?;
    let tls_mode = validate_tls_mode(&input.tls_mode)?;
    let username = input.username.trim().to_string();
    if username.is_empty() {
        return Err(AppError::Validation("Enter the SMTP username.".into()));
    }
    let sender_email = validate_email(&input.sender_email).map_err(AppError::Validation)?;
    let sender_name = if input.sender_name.trim().is_empty() {
        "NEXLOCK".to_string()
    } else {
        input.sender_name.trim().chars().take(80).collect()
    };

    let mut conn = core.db.lock();
    let tx = conn.transaction()?;
    let new_password = input.password.as_ref().map(|p| p.trim().to_string()).filter(|p| !p.is_empty());
    if let Some(pw) = new_password {
        if pw.len() > 512 {
            return Err(AppError::Validation("SMTP password is too long.".into()));
        }
        let blob = core.vault.encrypt(pw.as_bytes())?;
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, blob);
        repo::set_raw(&tx, "smtp_password_enc", &encoded)?;
    }
    repo::set_raw(&tx, "smtp_host", &host)?;
    repo::set_i64(&tx, "smtp_port", port as i64)?;
    repo::set_raw(&tx, "smtp_tls_mode", &tls_mode)?;
    repo::set_raw(&tx, "smtp_username", &username)?;
    repo::set_raw(&tx, "smtp_sender_email", &sender_email)?;
    repo::set_raw(&tx, "smtp_sender_name", &sender_name)?;
    repo::set_bool(&tx, "smtp_skipped", false)?;
    let user_id = repo::get_user(&tx)?.map(|u| u.id);
    repo::insert_event(
        &tx,
        &repo::NewEvent {
            user_id,
            event_type: "smtp_changed",
            severity: "info",
            description: "Email (SMTP) settings were updated.",
            app_id: None,
            metadata: Some(&format!("{{\"host\":\"{}\",\"port\":{},\"tls\":\"{}\"}}", host.replace('"', ""), port, tls_mode)),
        },
    )?;
    tx.commit()?;
    drop(conn);
    Ok(public_smtp_settings(core))
}

/// Send an email using the configured SMTP transport. Blocking network I/O.
pub fn send_email(core: &Core, to: &str, subject: &str, text: &str, html: &str) -> Result<(), AppError> {
    send_email_with_attachment(core, to, subject, text, html, None)
}

/// Send an email with an optional binary attachment (for example an intruder
/// JPEG snapshot). Blocking network I/O.
pub fn send_email_with_attachment(
    core: &Core,
    to: &str,
    subject: &str,
    text: &str,
    html: &str,
    attachment: Option<(&str, &str, &[u8])>,
) -> Result<(), AppError> {
    let cfg = load_smtp_config(core).ok_or_else(|| {
        AppError::Email("Email delivery is not configured. Add SMTP settings in Settings > Email & SMTP.".into())
    })?;
    // Test hook: intercept delivery (never set in production).
    if let Some(sink) = &core.email_sink {
        return sink(to, subject, text, html);
    }
    let from_addr = cfg.sender_email.parse().map_err(|_| AppError::Validation("Invalid sender email address.".into()))?;
    let to_addr = to.parse().map_err(|_| AppError::Validation("Invalid recipient email address.".into()))?;
    let from = Mailbox::new(Some(cfg.sender_name.clone()), from_addr);
    let alt = MultiPart::alternative_plain_html(text.to_string(), html.to_string());
    let message_builder = Message::builder()
        .from(from)
        .to(Mailbox::new(None, to_addr))
        .subject(subject);
    let message = if let Some((filename, mime, bytes)) = attachment {
        let ct = ContentType::parse(mime)
            .map_err(|_| AppError::Internal("Invalid attachment content type.".into()))?;
        let part = Attachment::new(filename.to_string()).body(bytes.to_vec(), ct);
        message_builder
            .multipart(MultiPart::mixed().multipart(alt).singlepart(part))
            .map_err(|e| AppError::Email(format!("Could not build the email: {e}")))?
    } else {
        message_builder
            .multipart(alt)
            .map_err(|e| AppError::Email(format!("Could not build the email: {e}")))?
    };

    let builder = match cfg.tls_mode.as_str() {
        "starttls" => SmtpTransport::starttls_relay(&cfg.host),
        _ => SmtpTransport::relay(&cfg.host),
    }
    .map_err(|e| AppError::Email(format!("SMTP configuration error: {}", sanitize_smtp_error(&e.to_string()))))?;

    let mailer = builder
        .port(cfg.port)
        .credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()))
        .timeout(Some(Duration::from_secs(25)))
        .build();

    mailer
        .send(&message)
        .map(|_| ())
        .map_err(|e| AppError::Email(format!("SMTP delivery failed: {}", sanitize_smtp_error(&e.to_string()))))
}

/// Self-test SMTP delivery during onboarding by emailing `sender_email` only
/// (prevents unauthenticated relay to arbitrary addresses).
pub fn send_onboarding_test_email(core: &Core) -> AppResult<EmailSendOutcome> {
    let cfg = load_smtp_config(core).ok_or_else(|| {
        AppError::Email("Save complete SMTP settings before sending a test email.".into())
    })?;
    let content = crate::email::templates::test_email(&cfg.sender_email);
    let outcome = send_and_record(
        core,
        None,
        "test",
        &cfg.sender_email,
        &content.subject,
        &content.text,
        &content.html,
    );
    Ok(outcome)
}

/// Record the attempt in `email_notifications` and try to deliver it. Never
/// returns an error: delivery failures are reported via the outcome and stored.
pub fn send_and_record(
    core: &Core,
    user_id: Option<i64>,
    notification_type: &str,
    to: &str,
    subject: &str,
    text: &str,
    html: &str,
) -> EmailSendOutcome {
    send_and_record_with_attachment(core, user_id, notification_type, to, subject, text, html, None)
}

/// Record the attempt in `email_notifications` and try to deliver it with an
/// optional binary attachment.
pub fn send_and_record_with_attachment(
    core: &Core,
    user_id: Option<i64>,
    notification_type: &str,
    to: &str,
    subject: &str,
    text: &str,
    html: &str,
    attachment: Option<(&str, &str, &[u8])>,
) -> EmailSendOutcome {
    let log_id = {
        let conn = core.db.lock();
        repo::insert_email_notification(&conn, user_id, notification_type, to, subject).ok()
    };
    match send_email_with_attachment(core, to, subject, text, html, attachment) {
        Ok(()) => {
            if let Some(id) = log_id {
                let conn = core.db.lock();
                let _ = repo::finish_email_notification(&conn, id, true, None);
            }
            EmailSendOutcome { sent: true, error: None }
        }
        Err(e) => {
            let msg = e.to_string();
            if let Some(id) = log_id {
                let conn = core.db.lock();
                let _ = repo::finish_email_notification(&conn, id, false, Some(&msg));
            }
            EmailSendOutcome { sent: false, error: Some(msg) }
        }
    }
}
