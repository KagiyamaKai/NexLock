//! Registration, email verification and registered-email change. Email codes
//! and links are hashed at rest, expiring, single-use and attempt-limited.
//! Verification never enables MFA and never unlocks anything.

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::email::smtp::send_and_record;
use crate::email::templates;
use crate::errors::{AppError, AppResult};
use crate::security::email_tokens as et;
use crate::security::password;
use crate::services::authentication_service;
use crate::util::{is_expired, now_plus_minutes, seconds_since, validate_email};
use crate::Core;

pub const MAX_EMAIL_CODE_ATTEMPTS: i64 = 5;

fn cooldown_remaining(last_created_at: Option<&str>, cooldown_secs: i64) -> i64 {
    match last_created_at {
        Some(ts) => (cooldown_secs - seconds_since(ts)).max(0),
        None => 0,
    }
}

fn send_verified_notice(core: &Core, user_id: i64, email: &str) {
    let content = templates::notification_email(
        "Email address verified",
        "Your email address was verified for NEXLOCK.",
        &[
            format!("Verified address: {email}"),
            "Email verification does not enable two-factor authentication and does not unlock protected applications.".to_string(),
            "You can now enable Google Authenticator in NEXLOCK under Google MFA.".to_string(),
        ],
        "If you did not verify this address, review your activity log and secure your account.",
    );
    let _ = send_and_record(
        core,
        Some(user_id),
        "verification_success",
        email,
        &content.subject,
        &content.text,
        &content.html,
    );
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

/// Create the single local account and send the first verification email.
pub fn register(core: &Core, email: &str, password: &str, confirm_password: &str) -> AppResult<RegisterResult> {
    let email = validate_email(email).map_err(AppError::Validation)?;
    {
        let conn = core.db.lock();
        if repo::count_users(&conn)? > 0 {
            return Err(AppError::Validation(
                "A NEXLOCK account already exists on this computer. Unlock it instead.".into(),
            ));
        }
    }
    if password != confirm_password {
        return Err(AppError::Validation("Passwords do not match.".into()));
    }
    password::validate_password_for_email(password, &email).map_err(AppError::Validation)?;
    // Argon2id hashing is intentionally expensive; keep the DB lock released.
    let hash = password::hash_secret(password)?;

    let code = et::generate_email_code();
    let link_token = et::generate_link_token();
    let settings = repo::get_app_settings(&core.db.lock());
    let expires_at = now_plus_minutes(settings.email_code_expiry_minutes);

    let (user_id, token_id) = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user_id = repo::insert_user(&tx, &email, &hash)?;
        let code_hash = et::hash_email_code(core.vault.pepper(), &code);
        let token_hash = et::hash_link_token(&link_token);
        let token_id = repo::insert_email_token(&tx, user_id, &token_hash, &code_hash, &expires_at)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "account_created",
                severity: "info",
                description: "NEXLOCK account created. Email verification is pending.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        (user_id, token_id)
    };

    let link = format!("nexlock://verify-email?token={link_token}");
    let content = templates::verification_email(&email, &code, &link, settings.email_code_expiry_minutes);
    let outcome = send_and_record(
        core,
        Some(user_id),
        "verification",
        &email,
        &content.subject,
        &content.text,
        &content.html,
    );
    let mut resend_in_seconds = settings.resend_cooldown_seconds;
    if outcome.sent {
        let conn = core.db.lock();
        let _ = repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "email_verification_sent",
                severity: "info",
                description: "Verification email sent to the registered address.",
                app_id: None,
                metadata: None,
            },
        );
    } else {
        // No email left the server: drop the token so the user can retry at once.
        let conn = core.db.lock();
        let _ = repo::delete_email_token(&conn, token_id);
        resend_in_seconds = 0;
    }

    Ok(RegisterResult {
        email,
        email_sent: outcome.sent,
        send_error: outcome.error,
        resend_in_seconds,
    })
}

/// Issue a fresh verification code + link for the current account.
pub fn resend_verification(core: &Core) -> AppResult<EmailVerificationResult> {
    let (user_id, email, verified) = {
        let conn = core.db.lock();
        let user = repo::get_user(&conn)?
            .ok_or_else(|| AppError::NotFound("No NEXLOCK account exists yet.".into()))?;
        (user.id, user.email, user.email_verified)
    };
    if verified {
        return Err(AppError::Validation("Your email address is already verified.".into()));
    }
    let settings = repo::get_app_settings(&core.db.lock());
    {
        let conn = core.db.lock();
        let last = repo::last_email_token_created_at(&conn, user_id)?;
        let remaining = cooldown_remaining(last.as_deref(), settings.resend_cooldown_seconds);
        if remaining > 0 {
            return Err(AppError::RateLimited(format!(
                "Please wait {remaining} second(s) before requesting another code."
            )));
        }
    }

    let code = et::generate_email_code();
    let link_token = et::generate_link_token();
    let expires_at = now_plus_minutes(settings.email_code_expiry_minutes);
    let token_id = {
        let conn = core.db.lock();
        let code_hash = et::hash_email_code(core.vault.pepper(), &code);
        let token_hash = et::hash_link_token(&link_token);
        repo::insert_email_token(&conn, user_id, &token_hash, &code_hash, &expires_at)?
    };
    let link = format!("nexlock://verify-email?token={link_token}");
    let content = templates::verification_email(&email, &code, &link, settings.email_code_expiry_minutes);
    let outcome = send_and_record(
        core,
        Some(user_id),
        "verification",
        &email,
        &content.subject,
        &content.text,
        &content.html,
    );
    if outcome.sent {
        let conn = core.db.lock();
        let _ = repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "email_verification_sent",
                severity: "info",
                description: "Verification email re-sent to the registered address.",
                app_id: None,
                metadata: None,
            },
        );
    } else {
        let conn = core.db.lock();
        let _ = repo::delete_email_token(&conn, token_id);
    }
    Ok(EmailVerificationResult {
        email_sent: outcome.sent,
        send_error: outcome.error,
        resend_in_seconds: if outcome.sent { settings.resend_cooldown_seconds } else { 0 },
    })
}

fn complete_email_verification(core: &Core, user_id: i64, token_id: i64, email: &str) -> AppResult<VerifyEmailResult> {
    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::mark_email_token_used(&tx, token_id)?;
        repo::set_email_verified(&tx, user_id, email)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "email_verified",
                severity: "info",
                description: "Registered email address verified.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    send_verified_notice(core, user_id, email);
    Ok(VerifyEmailResult {
        email: email.to_string(),
        verified: true,
    })
}

/// Verify with the 6-digit code shown in the email.
pub fn verify_email_code(core: &Core, code: &str) -> AppResult<VerifyEmailResult> {
    let normalized = et::normalize_email_code(code);
    let user = {
        let conn = core.db.lock();
        repo::get_user(&conn)?.ok_or_else(|| AppError::NotFound("No NEXLOCK account exists yet.".into()))?
    };
    if user.email_verified {
        return Ok(VerifyEmailResult {
            email: user.email,
            verified: true,
        });
    }
    let token = {
        let conn = core.db.lock();
        repo::latest_email_token(&conn, user.id)?
            .ok_or_else(|| AppError::Validation("No verification code is pending. Request a new code.".into()))?
    };
    if is_expired(&token.expires_at) {
        return Err(AppError::Validation(
            "Verification code expired. Request a new code.".into(),
        ));
    }
    if token.attempts >= MAX_EMAIL_CODE_ATTEMPTS {
        return Err(AppError::Validation(
            "Too many incorrect attempts. Request a new verification code.".into(),
        ));
    }
    if !et::is_valid_code_shape(&normalized) {
        return Err(AppError::Validation("Enter the 6-digit code from the email.".into()));
    }
    let candidate = et::hash_email_code(core.vault.pepper(), &normalized);
    if !et::constant_time_eq(&candidate, &token.code_hash) {
        let conn = core.db.lock();
        let attempts = repo::increment_email_token_attempts(&conn, token.id)?;
        if attempts >= MAX_EMAIL_CODE_ATTEMPTS {
            repo::mark_email_token_used(&conn, token.id)?;
            return Err(AppError::Unauthorized(
                "Too many incorrect codes. Request a new verification code.".into(),
            ));
        }
        return Err(AppError::Unauthorized(format!(
            "Incorrect verification code. {} attempt(s) remaining.",
            MAX_EMAIL_CODE_ATTEMPTS - attempts
        )));
    }
    complete_email_verification(core, user.id, token.id, &user.email)
}

/// Verify with the token embedded in the `nexlock://verify-email` link.
pub fn verify_email_link(core: &Core, link_token: &str) -> AppResult<VerifyEmailResult> {
    let hash = et::hash_link_token(link_token);
    let token = {
        let conn = core.db.lock();
        repo::get_email_token_by_hash(&conn, &hash)?
            .ok_or_else(|| AppError::Unauthorized("This verification link is invalid or was already used.".into()))?
    };
    if is_expired(&token.expires_at) {
        return Err(AppError::Validation(
            "This verification link has expired. Request a new code in NEXLOCK.".into(),
        ));
    }
    if token.attempts >= MAX_EMAIL_CODE_ATTEMPTS {
        return Err(AppError::Validation(
            "This verification link is no longer valid. Request a new code in NEXLOCK.".into(),
        ));
    }
    let user = {
        let conn = core.db.lock();
        repo::get_user_by_id(&conn, token.user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?
    };
    if user.email_verified {
        return Ok(VerifyEmailResult {
            email: user.email,
            verified: true,
        });
    }
    if token.used_at.is_some() {
        // Used tokens are either already completed (handled above) or were
        // superseded by a newer verification email and must not work.
        return Err(AppError::Unauthorized(
            "This verification link is invalid or was already used.".into(),
        ));
    }
    complete_email_verification(core, user.id, token.id, &user.email)
}

/// Accept either a 6-digit code or a link token (used by deep links + UI).
pub fn verify_email(core: &Core, token_or_code: &str) -> AppResult<VerifyEmailResult> {
    let trimmed = token_or_code.trim();
    let looks_like_link = trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    if looks_like_link {
        verify_email_link(core, trimmed)
    } else {
        verify_email_code(core, trimmed)
    }
}

// ---------------------------------------------------------------------------
// Change registered email
// ---------------------------------------------------------------------------

fn send_change_email(core: &Core, user_id: i64, new_email: &str, code: &str, link_token: &str, expiry_minutes: i64) -> crate::email::smtp::EmailSendOutcome {
    let link = format!("nexlock://confirm-email?token={link_token}");
    let content = templates::email_change_email(new_email, code, &link, expiry_minutes);
    send_and_record(
        core,
        Some(user_id),
        "email_change",
        new_email,
        &content.subject,
        &content.text,
        &content.html,
    )
}

/// Step 1 of changing the registered email: primary auth (+ TOTP when MFA is
/// enabled), then send a verification code to the new address.
pub fn begin_email_change(core: &Core, user_id: i64, reauth: &ReauthInput, new_email: &str) -> AppResult<ChangeEmailStartResult> {
    let new_email = validate_email(new_email).map_err(AppError::Validation)?;
    let current_email = {
        let conn = core.db.lock();
        repo::get_user_by_id(&conn, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?
            .email
    };
    if new_email == current_email {
        return Err(AppError::Validation("That is already your registered email address.".into()));
    }
    // Matrix: change registered email = primary auth + TOTP + verify new email.
    // TOTP is enforced whenever MFA is enabled.
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    issue_email_change(core, user_id, &new_email, true)
}

/// Re-send the verification code to the pending new address (same cooldown).
pub fn resend_email_change(core: &Core, user_id: i64) -> AppResult<ChangeEmailStartResult> {
    let pending = {
        let conn = core.db.lock();
        repo::latest_email_change(&conn, user_id)?
            .ok_or_else(|| AppError::Validation("No email change is pending. Start again.".into()))?
    };
    if is_expired(&pending.expires_at) {
        let conn = core.db.lock();
        let _ = repo::delete_email_change(&conn, pending.id);
        return Err(AppError::Validation("The verification code expired. Start the email change again.".into()));
    }
    issue_email_change(core, user_id, &pending.new_email, false)
}

fn issue_email_change(core: &Core, user_id: i64, new_email: &str, log_request_event: bool) -> AppResult<ChangeEmailStartResult> {
    let settings = repo::get_app_settings(&core.db.lock());
    {
        let conn = core.db.lock();
        let last = repo::last_email_change_created_at(&conn, user_id)?;
        let remaining = cooldown_remaining(last.as_deref(), settings.resend_cooldown_seconds);
        if remaining > 0 {
            return Err(AppError::RateLimited(format!(
                "Please wait {remaining} second(s) before requesting another code."
            )));
        }
    }
    let code = et::generate_email_code();
    let link_token = et::generate_link_token();
    let expires_at = now_plus_minutes(settings.email_code_expiry_minutes);
    let request_id = {
        let conn = core.db.lock();
        let code_hash = et::hash_email_code(core.vault.pepper(), &code);
        let token_hash = et::hash_link_token(&link_token);
        let id = repo::insert_email_change(&conn, user_id, new_email, &token_hash, &code_hash, &expires_at)?;
        if log_request_event {
            repo::insert_event(
                &conn,
                &repo::NewEvent {
                    user_id: Some(user_id),
                    event_type: "email_change_requested",
                    severity: "info",
                    description: "Email change requested. A verification code was sent to the new address.",
                    app_id: None,
                    metadata: None,
                },
            )?;
        }
        id
    };
    let outcome = send_change_email(core, user_id, new_email, &code, &link_token, settings.email_code_expiry_minutes);
    if !outcome.sent {
        let conn = core.db.lock();
        let _ = repo::delete_email_change(&conn, request_id);
    }
    Ok(ChangeEmailStartResult {
        new_email: new_email.to_string(),
        resend_in_seconds: if outcome.sent { settings.resend_cooldown_seconds } else { 0 },
        email_sent: outcome.sent,
        send_error: outcome.error,
    })
}

fn apply_email_change(core: &Core, request: repo::EmailChangeRow) -> AppResult<VerifyEmailResult> {
    let old_email = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user = repo::get_user_by_id(&tx, request.user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        repo::mark_email_change_verified(&tx, request.id)?;
        repo::update_verified_email(&tx, request.user_id, &request.new_email)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(request.user_id),
                event_type: "email_changed",
                severity: "warning",
                description: "Registered email address was changed and verified.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        user.email
    };

    // Notify the OLD address (security notice) and confirm to the NEW address.
    let prefs = {
        let conn = core.db.lock();
        repo::get_notification_prefs(&conn, request.user_id).ok()
    };
    if prefs.map(|p| p.email_enabled).unwrap_or(true) {
        let old_notice = templates::notification_email(
            "Email address changed",
            "The registered email address for your NEXLOCK account was changed.",
            &[
                format!("Previous address: {old_email}"),
                format!("New address: {}", request.new_email),
                "This change was confirmed from inside NEXLOCK using your password or PIN and authenticator code.".to_string(),
            ],
            "If you did not make this change, someone may have access to your computer. Change your password and review your activity log.",
        );
        let _ = send_and_record(
            core,
            Some(request.user_id),
            "email_changed",
            &old_email,
            &old_notice.subject,
            &old_notice.text,
            &old_notice.html,
        );
        let new_notice = templates::notification_email(
            "New email address confirmed",
            "This address is now the registered email for your NEXLOCK account.",
            &[
                format!("Registered address: {}", request.new_email),
                "Verification and recovery emails will be sent to this address.".to_string(),
            ],
            "If you did not confirm this change, change your password and review your activity log.",
        );
        let _ = send_and_record(
            core,
            Some(request.user_id),
            "email_changed",
            &request.new_email,
            &new_notice.subject,
            &new_notice.text,
            &new_notice.html,
        );
    }

    Ok(VerifyEmailResult {
        email: request.new_email,
        verified: true,
    })
}

/// Step 2: confirm the new email with the 6-digit code.
pub fn verify_email_change_code(core: &Core, user_id: i64, code: &str) -> AppResult<VerifyEmailResult> {
    let normalized = et::normalize_email_code(code);
    let request = {
        let conn = core.db.lock();
        repo::latest_email_change(&conn, user_id)?
            .ok_or_else(|| AppError::Validation("No email change is pending. Start again.".into()))?
    };
    if is_expired(&request.expires_at) {
        let conn = core.db.lock();
        let _ = repo::delete_email_change(&conn, request.id);
        return Err(AppError::Validation("Verification code expired. Start the email change again.".into()));
    }
    if request.attempts >= MAX_EMAIL_CODE_ATTEMPTS {
        return Err(AppError::Validation(
            "Too many incorrect attempts. Start the email change again.".into(),
        ));
    }
    if !et::is_valid_code_shape(&normalized) {
        return Err(AppError::Validation("Enter the 6-digit code from the email.".into()));
    }
    let candidate = et::hash_email_code(core.vault.pepper(), &normalized);
    if !et::constant_time_eq(&candidate, &request.code_hash) {
        let conn = core.db.lock();
        let attempts = repo::increment_email_change_attempts(&conn, request.id)?;
        if attempts >= MAX_EMAIL_CODE_ATTEMPTS {
            repo::mark_email_change_verified(&conn, request.id)?;
            return Err(AppError::Unauthorized(
                "Too many incorrect codes. Start the email change again.".into(),
            ));
        }
        return Err(AppError::Unauthorized(format!(
            "Incorrect verification code. {} attempt(s) remaining.",
            MAX_EMAIL_CODE_ATTEMPTS - attempts
        )));
    }
    apply_email_change(core, request)
}

/// Step 2 via the `nexlock://confirm-email` link.
pub fn verify_email_change_link(core: &Core, link_token: &str) -> AppResult<VerifyEmailResult> {
    let hash = et::hash_link_token(link_token);
    let request = {
        let conn = core.db.lock();
        repo::get_email_change_by_hash(&conn, &hash)?
            .ok_or_else(|| AppError::Unauthorized("This confirmation link is invalid or was already used.".into()))?
    };
    if is_expired(&request.expires_at) {
        return Err(AppError::Validation(
            "This confirmation link has expired. Request a new code in NEXLOCK.".into(),
        ));
    }
    apply_email_change(core, request)
}

pub fn cancel_email_change(core: &Core, user_id: i64) -> AppResult<()> {
    let conn = core.db.lock();
    if let Some(req) = repo::latest_email_change(&conn, user_id)? {
        repo::delete_email_change(&conn, req.id)?;
    }
    Ok(())
}
