//! Secure password recovery. Steps: registered email -> email code ->
//! TOTP or single-use recovery code (when MFA is enabled) -> new password.
//! Completing a reset revokes every session and sends a notification email.
//! Email alone can never bypass MFA.

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::email::smtp::{send_and_record, smtp_configured};
use crate::email::templates;
use crate::errors::{AppError, AppResult};
use crate::security::email_tokens as et;
use crate::security::password;
use crate::services::authentication_service::{self, LOCAL_ID};
use crate::services::mfa_service;
use crate::services::notification_service::{self, NotifyCategory};
use crate::util::{is_expired, now_plus_minutes, seconds_since, seconds_until, validate_email};
use crate::Core;

const MAX_ATTEMPTS: i64 = 5;

fn cooldown_remaining(last_created_at: Option<&str>, cooldown_secs: i64) -> i64 {
    match last_created_at {
        Some(ts) => (cooldown_secs - seconds_since(ts)).max(0),
        None => 0,
    }
}

/// Step 1: send a recovery code to the registered, verified email address.
pub fn start(core: &Core, email: &str) -> AppResult<RecoveryStartResult> {
    let email = validate_email(email).map_err(AppError::Validation)?;
    let user = {
        let conn = core.db.lock();
        repo::get_user_by_email(&conn, &email)?
            .ok_or_else(|| AppError::Validation("No NEXLOCK account is registered with that email address.".into()))?
    };
    if !user.email_verified {
        return Err(AppError::Validation(
            "This email address is not verified yet. Open NEXLOCK to resend the verification code.".into(),
        ));
    }
    if !smtp_configured(core) {
        return Err(AppError::Email(
            "Email delivery is not configured, so recovery codes cannot be sent. Configure SMTP in NEXLOCK settings.".into(),
        ));
    }
    let settings = repo::get_app_settings(&core.db.lock());
    {
        let conn = core.db.lock();
        let last = repo::latest_reset_created_at(&conn, user.id)?;
        let remaining = cooldown_remaining(last.as_deref(), settings.resend_cooldown_seconds);
        if remaining > 0 {
            return Err(AppError::RateLimited(format!(
                "Please wait {remaining} second(s) before requesting another recovery code."
            )));
        }
    }
    let mfa_enabled = mfa_service::is_enabled(core, user.id)?;
    let code = et::generate_email_code();
    let link_token = et::generate_link_token();
    let expires_at = now_plus_minutes(settings.reset_code_expiry_minutes);
    let token_id = {
        let conn = core.db.lock();
        let code_hash = et::hash_email_code(core.vault.pepper(), &code);
        let token_hash = et::hash_link_token(&link_token);
        let id = repo::insert_reset_token(&conn, user.id, &token_hash, &code_hash, &expires_at)?;
        repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(user.id),
                event_type: "recovery_email_sent",
                severity: "info",
                description: "Password recovery code sent to the registered email address.",
                app_id: None,
                metadata: None,
            },
        )?;
        id
    };
    let link = format!("nexlock://reset-password?token={link_token}");
    let content = templates::password_reset_email(&user.email, &code, &link, settings.reset_code_expiry_minutes);
    let outcome = send_and_record(
        core,
        Some(user.id),
        "password_reset",
        &user.email,
        &content.subject,
        &content.text,
        &content.html,
    );
    if !outcome.sent {
        let conn = core.db.lock();
        let _ = repo::delete_reset_token(&conn, token_id);
        return Err(AppError::Email(
            outcome.error.unwrap_or_else(|| "The recovery email could not be sent.".into()),
        ));
    }
    Ok(RecoveryStartResult {
        message: format!(
            "We sent a 6-digit recovery code to {}. It expires in {} minutes.",
            mask_email(&user.email),
            settings.reset_code_expiry_minutes
        ),
        resend_in_seconds: settings.resend_cooldown_seconds,
        mfa_enabled,
    })
}

pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(|c| c.to_string()).unwrap_or_default();
            format!("{first}***@{domain}")
        }
        None => email.to_string(),
    }
}

fn rotate_to_flow_token(core: &Core, token: &repo::ResetTokenRow, email: &str) -> AppResult<RecoveryFlowState> {
    let flow_token = et::generate_link_token();
    let flow_hash = et::hash_link_token(&flow_token);
    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::update_reset_token_hash(&tx, token.id, &flow_hash)?;
        repo::set_reset_email_verified(&tx, token.id)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(token.user_id),
                event_type: "recovery_email_verified",
                severity: "info",
                description: "Recovery email code verified. Authenticator verification is next.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    Ok(RecoveryFlowState {
        flow_token,
        mfa_enabled: mfa_service::is_enabled(core, token.user_id)?,
        email: email.to_string(),
    })
}

fn load_pending_token(conn: &rusqlite::Connection, user_id: i64) -> AppResult<repo::ResetTokenRow> {
    repo::latest_reset_token(conn, user_id)?
        .ok_or_else(|| AppError::Validation("No recovery is in progress. Start again.".into()))
}

/// Step 2: verify the 6-digit email code; returns a short-lived flow token for
/// the remaining steps. The emailed link token is invalidated by this call.
pub fn verify_email_code(core: &Core, email: &str, code: &str) -> AppResult<RecoveryFlowState> {
    let email = validate_email(email).map_err(AppError::Validation)?;
    let normalized = et::normalize_email_code(code);
    let (user, token) = {
        let conn = core.db.lock();
        let user = repo::get_user_by_email(&conn, &email)?
            .ok_or_else(|| AppError::Unauthorized("Invalid or expired recovery code.".into()))?;
        let token = load_pending_token(&conn, user.id)?;
        (user, token)
    };
    if is_expired(&token.expires_at) {
        return Err(AppError::Validation("The recovery code expired. Request a new one.".into()));
    }
    if token.attempts >= MAX_ATTEMPTS {
        return Err(AppError::Validation(
            "Too many incorrect attempts. Request a new recovery code.".into(),
        ));
    }
    if !et::is_valid_code_shape(&normalized) {
        return Err(AppError::Validation("Enter the 6-digit code from the email.".into()));
    }
    let candidate = et::hash_email_code(core.vault.pepper(), &normalized);
    if !et::constant_time_eq(&candidate, &token.code_hash) {
        let conn = core.db.lock();
        let attempts = repo::increment_reset_attempts(&conn, token.id)?;
        if attempts >= MAX_ATTEMPTS {
            repo::mark_reset_used(&conn, token.id)?;
            return Err(AppError::Unauthorized(
                "Too many incorrect codes. Request a new recovery code.".into(),
            ));
        }
        return Err(AppError::Unauthorized(format!(
            "Incorrect recovery code. {} attempt(s) remaining.",
            MAX_ATTEMPTS - attempts
        )));
    }
    rotate_to_flow_token(core, &token, &user.email)
}

/// Step 2 via the `nexlock://reset-password` link. Returns a flow token.
pub fn verify_email_link(core: &Core, link_token: &str) -> AppResult<RecoveryFlowState> {
    let hash = et::hash_link_token(link_token);
    let (user, token) = {
        let conn = core.db.lock();
        let token = repo::get_reset_token_by_hash(&conn, &hash)?
            .ok_or_else(|| AppError::Unauthorized("This recovery link is invalid or was already used.".into()))?;
        let user = repo::get_user_by_id(&conn, token.user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        (user, token)
    };
    if token.used_at.is_some() {
        return Err(AppError::Unauthorized("This recovery link was already used.".into()));
    }
    if is_expired(&token.expires_at) {
        return Err(AppError::Validation("This recovery link expired. Request a new code in NEXLOCK.".into()));
    }
    if token.attempts >= MAX_ATTEMPTS {
        return Err(AppError::Validation(
            "This recovery link is no longer valid. Request a new code in NEXLOCK.".into(),
        ));
    }
    rotate_to_flow_token(core, &token, &user.email)
}

fn load_flow(core: &Core, flow_token: &str) -> AppResult<(repo::ResetTokenRow, User)> {
    let hash = et::hash_link_token(flow_token);
    let conn = core.db.lock();
    let token = repo::get_reset_token_by_hash(&conn, &hash)?
        .ok_or_else(|| AppError::Unauthorized("Recovery session expired or invalid. Start again.".into()))?;
    let user = repo::get_user_by_id(&conn, token.user_id)?
        .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
    Ok((token, user))
}

fn ensure_flow_active(token: &repo::ResetTokenRow) -> AppResult<()> {
    if token.used_at.is_some() {
        return Err(AppError::Validation("This recovery was already completed. Start again if needed.".into()));
    }
    if is_expired(&token.expires_at) {
        return Err(AppError::Validation("The recovery session expired. Start again.".into()));
    }
    if token.email_verified_at.is_none() {
        return Err(AppError::Validation("Verify the email code first.".into()));
    }
    Ok(())
}

/// Inspect an in-progress flow (used when resuming after a deep link).
pub fn inspect_flow(core: &Core, flow_token: &str) -> AppResult<RecoveryFlowInfo> {
    let (token, user) = load_flow(core, flow_token)?;
    let mfa_enabled = mfa_service::is_enabled(core, user.id)?;
    Ok(RecoveryFlowInfo {
        email: user.email,
        mfa_enabled,
        email_verified: token.email_verified_at.is_some(),
        mfa_verified: token.mfa_verified_at.is_some(),
        expired: is_expired(&token.expires_at) || token.used_at.is_some(),
        remaining_seconds: seconds_until(&token.expires_at),
    })
}

fn mark_mfa_verified(core: &Core, token_id: i64) -> AppResult<()> {
    let conn = core.db.lock();
    repo::set_reset_mfa_verified(&conn, token_id)?;
    Ok(())
}

/// Step 3a: verify a Google Authenticator code for this recovery flow.
pub fn verify_mfa_totp(core: &Core, flow_token: &str, code: &str) -> AppResult<RecoveryFlowInfo> {
    let (token, user) = load_flow(core, flow_token)?;
    ensure_flow_active(&token)?;
    if !mfa_service::is_enabled(core, user.id)? {
        return Err(AppError::Validation("Google Authenticator is not enabled for this account.".into()));
    }
    match mfa_service::verify_totp(core, user.id, code, "recovery") {
        Ok(()) => {
            {
                let conn = core.db.lock();
                repo::insert_event(
                    &conn,
                    &repo::NewEvent {
                        user_id: Some(user.id),
                        event_type: "recovery_totp_verified",
                        severity: "info",
                        description: "Authenticator code verified during password recovery.",
                        app_id: None,
                        metadata: None,
                    },
                )?;
            }
            mark_mfa_verified(core, token.id)?;
            inspect_flow(core, flow_token)
        }
        Err(e) => {
            {
                let conn = core.db.lock();
                let _ = repo::insert_event(
                    &conn,
                    &repo::NewEvent {
                        user_id: Some(user.id),
                        event_type: "recovery_totp_failed",
                        severity: "warning",
                        description: "A recovery attempt failed authenticator verification.",
                        app_id: None,
                        metadata: None,
                    },
                );
            }
            Err(e)
        }
    }
}

/// Step 3b: use a single-use recovery code (MFA stays enabled).
pub fn verify_mfa_recovery_code(core: &Core, flow_token: &str, code: &str) -> AppResult<RecoveryFlowInfo> {
    let (token, user) = load_flow(core, flow_token)?;
    ensure_flow_active(&token)?;
    if !mfa_service::is_enabled(core, user.id)? {
        return Err(AppError::Validation("Google Authenticator is not enabled for this account.".into()));
    }
    mfa_service::use_recovery_code(core, user.id, code)?;
    mark_mfa_verified(core, token.id)?;
    inspect_flow(core, flow_token)
}

/// Step 4: set the new password. Revokes every session and notifies the user.
pub fn complete(core: &Core, flow_token: &str, new_password: &str, confirm_password: &str) -> AppResult<()> {
    let (token, user) = load_flow(core, flow_token)?;
    ensure_flow_active(&token)?;
    let mfa_enabled = mfa_service::is_enabled(core, user.id)?;
    if mfa_enabled && token.mfa_verified_at.is_none() {
        return Err(AppError::Unauthorized(
            "Verify your Google Authenticator code or a recovery code before setting a new password.".into(),
        ));
    }
    if new_password != confirm_password {
        return Err(AppError::Validation("Passwords do not match.".into()));
    }
    password::validate_password_for_email(new_password, &user.email).map_err(AppError::Validation)?;
    let hash = password::hash_secret(new_password)?;

    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::update_password_hash(&tx, user.id, &hash)?;
        repo::mark_reset_used(&tx, token.id)?;
        let revoked = repo::revoke_all_sessions(&tx, user.id)?;
        // Clear the primary lockout chain after a verified recovery.
        repo::record_attempt(&tx, Some(user.id), LOCAL_ID, "password", true, "recovery", None)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user.id),
                event_type: "password_reset_completed",
                severity: "warning",
                description: &format!(
                    "Master password was reset through email recovery. {revoked} session(s) were revoked."
                ),
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }

    notification_service::send_security_email(
        core,
        user.id,
        NotifyCategory::Recovery,
        "password_reset",
        "Password reset completed",
        "Your NEXLOCK master password was reset using email recovery.",
        &[
            format!("Account: {}", user.email),
            "Every active session was signed out.".to_string(),
            if mfa_enabled {
                "Google Authenticator remains enabled. If you used a recovery code, replace your authenticator and regenerate recovery codes.".to_string()
            } else {
                "Google Authenticator is not enabled for this account.".to_string()
            },
        ],
        "If you did not reset your password, someone may have access to your email account. Reset it again and review your activity log.",
    );
    Ok(())
}

/// Cancel an in-progress flow (marks the token used).
pub fn cancel(core: &Core, flow_token: &str) -> AppResult<()> {
    let hash = et::hash_link_token(flow_token);
    let conn = core.db.lock();
    if let Some(token) = repo::get_reset_token_by_hash(&conn, &hash)? {
        repo::mark_reset_used(&conn, token.id)?;
    }
    Ok(())
}

/// Seconds until a new recovery email may be requested.
pub fn resend_cooldown(core: &Core) -> AppResult<i64> {
    let (user, settings) = {
        let conn = core.db.lock();
        let user = repo::get_user(&conn)?;
        let settings = repo::get_app_settings(&conn);
        (user, settings)
    };
    let Some(user) = user else { return Ok(0) };
    let conn = core.db.lock();
    let last = repo::latest_reset_created_at(&conn, user.id)?;
    Ok(cooldown_remaining(last.as_deref(), settings.resend_cooldown_seconds))
}

#[allow(dead_code)]
fn _keep_imports() {
    let _ = authentication_service::PRIMARY_METHODS;
}
