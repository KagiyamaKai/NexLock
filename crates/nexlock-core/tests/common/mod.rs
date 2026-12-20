//! Shared helpers for the integration tests: an in-memory core with a captured
//! email sink, plus small utilities for reading codes out of emails and
//! computing TOTP codes for the enrollment secret.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::email::smtp::save_smtp_settings;
use nexlock_core::security::totp;
use nexlock_core::services::{email_verification_service, mfa_service};
use nexlock_core::Core;

pub const TEST_EMAIL: &str = "tester@example.com";
pub const TEST_PASSWORD: &str = "Tr4il!Blazer#92x";
pub const SECOND_PASSWORD: &str = "N3bula!Falcon#77";

#[derive(Debug, Clone)]
pub struct SentMail {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

#[derive(Clone, Default)]
pub struct Mailbox {
    pub sent: Arc<Mutex<Vec<SentMail>>>,
}

impl Mailbox {
    pub fn len(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn all(&self) -> Vec<SentMail> {
        self.sent.lock().unwrap().clone()
    }

    pub fn last(&self) -> SentMail {
        self.sent.lock().unwrap().last().cloned().expect("no email was sent")
    }

    /// Subject of the most recent message.
    pub fn last_subject(&self) -> String {
        self.last().subject
    }

    /// 6-digit code from the most recent message body.
    pub fn last_code(&self) -> String {
        extract_code(&self.last().text)
    }

    /// Link token from the most recent message body (`token=...`).
    pub fn last_link_token(&self) -> String {
        extract_link_token(&self.last().text)
    }

    pub fn clear(&self) {
        self.sent.lock().unwrap().clear();
    }
}

/// Build an in-memory core whose outgoing email is captured instead of sent.
pub fn test_core() -> (Core, Mailbox) {
    let mut core = Core::open_in_memory().expect("in-memory core");
    let mailbox = Mailbox::default();
    let sink = mailbox.clone();
    core.email_sink = Some(Arc::new(move |to, subject, text, html| {
        sink.sent.lock().unwrap().push(SentMail {
            to: to.to_string(),
            subject: subject.to_string(),
            text: text.to_string(),
            html: html.to_string(),
        });
        Ok(())
    }));
    (core, mailbox)
}

/// Configure SMTP (never contacted because the sink intercepts delivery).
pub fn configure_email(core: &Core) {
    let input = SmtpSettingsInput {
        host: "smtp.example.invalid".into(),
        port: 465,
        tls_mode: "tls".into(),
        username: TEST_EMAIL.into(),
        password: Some("app-password-for-tests".into()),
        sender_email: TEST_EMAIL.into(),
        sender_name: "NEXLOCK Tests".into(),
    };
    save_smtp_settings(core, &input).expect("smtp settings");
}

/// Create a registered, verified account and return `(core, mailbox, user_id)`.
pub fn verified_account() -> (Core, Mailbox, i64) {
    let (core, mailbox) = test_core();
    configure_email(&core);
    let registered = email_verification_service::register(&core, TEST_EMAIL, TEST_PASSWORD, TEST_PASSWORD)
        .expect("register");
    assert!(registered.email_sent, "verification email must be captured");
    let code = mailbox.last_code();
    let verified = email_verification_service::verify_email(&core, &code).expect("verify email");
    assert!(verified.verified);
    let user_id = {
        let conn = core.db.lock();
        repo::get_user(&conn).expect("user query").expect("user exists").id
    };
    // Allow repeated verification/recovery emails inside a single test run by
    // backdating the recorded creation timestamps past the resend cooldown.
    clear_resend_cooldown(&core);
    (core, mailbox, user_id)
}

/// Backdate every stored email-token creation time so resend cooldowns are
/// considered elapsed. The cooldown setting itself is clamped to >= 30 s, so
/// tests move the timestamps instead of changing the setting.
pub fn clear_resend_cooldown(core: &Core) {
    let past = (chrono::Utc::now() - chrono::Duration::minutes(10))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let conn = core.db.lock();
    for table in [
        "email_verification_tokens",
        "email_change_requests",
        "password_reset_tokens",
    ] {
        let _ = conn.execute(
            &format!("UPDATE {table} SET created_at = ?1"),
            rusqlite::params![past],
        );
    }
}

/// Clear the stored TOTP replay counter so a fresh code for the current step
/// can be used. Only for tests: real usage waits for the next 30-second step.
pub fn reset_totp_replay(core: &Core, user_id: i64) {
    let conn = core.db.lock();
    conn.execute(
        "UPDATE mfa_configuration SET last_accepted_counter = NULL WHERE user_id = ?1",
        rusqlite::params![user_id],
    )
    .expect("reset replay counter");
}

/// A valid TOTP code for the current step, bypassing the replay counter first.
pub fn totp_fresh(core: &Core, user_id: i64, secret_b32: &str) -> String {
    reset_totp_replay(core, user_id);
    totp_code(secret_b32, 0)
}

/// Enable Google Authenticator and return `(enrollment_secret_b32, recovery_codes)`.
pub fn enable_mfa(core: &Core, user_id: i64) -> (String, Vec<String>) {
    let enrollment = mfa_service::begin_enrollment(
        core,
        user_id,
        &ReauthInput {
            method: "password".into(),
            credential: TEST_PASSWORD.into(),
            totp: None,
        },
    )
    .expect("begin enrollment");
    let code = totp_code(&enrollment.secret, 0);
    let confirmed = mfa_service::confirm_enrollment(core, user_id, &code).expect("confirm enrollment");
    assert!(confirmed.enabled);
    let codes = confirmed.recovery_codes.expect("recovery codes on first enrollment");
    (enrollment.secret, codes)
}

/// Compute a TOTP code for the given secret at `now + offset_steps * 30s`.
pub fn totp_code(secret_b32: &str, offset_steps: i64) -> String {
    let secret = totp::base32_decode(secret_b32).expect("base32 secret");
    let now = chrono::Utc::now().timestamp() + offset_steps * 30;
    totp::totp_at(&secret, now.max(0) as u64)
}

pub fn reauth_password(password: &str) -> ReauthInput {
    ReauthInput {
        method: "password".into(),
        credential: password.into(),
        totp: None,
    }
}

/// Find the first 6-digit run in an email body (codes may be space separated).
pub fn extract_code(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    for start in 0..chars.len() {
        if !chars[start].is_ascii_digit() {
            continue;
        }
        let mut digits = String::new();
        let mut i = start;
        while i < chars.len() && digits.len() < 6 {
            let c = chars[i];
            if c.is_ascii_digit() {
                digits.push(c);
                i += 1;
            } else if c == ' ' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() && !digits.is_empty() {
                i += 1;
            } else {
                break;
            }
        }
        if digits.len() == 6 {
            return digits;
        }
    }
    panic!("no 6-digit code found in email body: {text}");
}

/// Find the `token=` value of a `nexlock://` link in an email body.
pub fn extract_link_token(text: &str) -> String {
    let marker = "token=";
    let start = text.find(marker).unwrap_or_else(|| panic!("no token link in email: {text}")) + marker.len();
    let token: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    assert_eq!(token.len(), 64, "unexpected token length");
    token
}

/// All queued cloud events with the given status.
pub fn queue_statuses(core: &Core) -> Vec<(String, String, i64)> {
    let conn = core.db.lock();
    let rows = repo::list_all(&conn, 200).expect("queue rows");
    rows.into_iter()
        .map(|r| (r.event_id, r.status, r.attempts))
        .collect()
}
