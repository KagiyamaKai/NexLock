//! Email helpers exposed to the Settings screen: test email and delivery log.

use crate::database::models::EmailNotificationRow;
use crate::database::repositories as repo;
use crate::email::smtp::{send_and_record, smtp_configured, EmailSendOutcome};
use crate::email::templates;
use crate::errors::{AppError, AppResult};
use crate::Core;

/// Send a test message to the registered (verified) address. Requires SMTP to
/// be configured; the result is recorded in `email_notifications`.
pub fn send_test_email(core: &Core, user_id: i64) -> AppResult<EmailSendOutcome> {
    if !smtp_configured(core) {
        return Err(AppError::Email(
            "Email delivery is not configured. Enter your SMTP settings and save them first.".into(),
        ));
    }
    let user = {
        let conn = core.db.lock();
        repo::get_user_by_id(&conn, user_id)?.ok_or_else(|| AppError::NotFound("Account not found.".into()))?
    };
    if !user.email_verified {
        return Err(AppError::Validation(
            "Verify your email address before sending test emails.".into(),
        ));
    }
    let content = templates::test_email(&user.email);
    let outcome = send_and_record(
        core,
        Some(user_id),
        "test",
        &user.email,
        &content.subject,
        &content.text,
        &content.html,
    );
    Ok(outcome)
}

pub fn email_log(core: &Core, limit: i64) -> AppResult<Vec<EmailNotificationRow>> {
    let conn = core.db.lock();
    repo::list_email_notifications(&conn, limit.clamp(1, 200))
}

/// True when the account has a verified email and SMTP is configured.
pub fn email_ready(core: &Core, user_id: i64) -> AppResult<bool> {
    let conn = core.db.lock();
    let verified = repo::get_user_by_id(&conn, user_id)?
        .map(|u| u.email_verified)
        .unwrap_or(false);
    drop(conn);
    Ok(verified && smtp_configured(core))
}
