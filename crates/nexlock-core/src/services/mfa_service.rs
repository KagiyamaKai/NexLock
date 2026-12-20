//! Google Authenticator-compatible TOTP (RFC 6238), recovery codes and the
//! sensitive operations around them. TOTP verification is fully offline.

use base64::Engine as _;
use chrono::Utc;

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::errors::{AppError, AppResult};
use crate::security::email_tokens::constant_time_eq;
use crate::security::rate_limiter::{self, format_lockout};
use crate::security::recovery_codes as rc;
use crate::security::totp::{self, TotpError};
use crate::services::authentication_service::{self, LOCAL_ID};
use crate::services::notification_service::{self, NotifyCategory};
use crate::util::{is_expired, now_plus_minutes, seconds_until};
use crate::Core;

const PENDING_ENC_KEY: &str = "mfa_pending_secret_enc";
const PENDING_EXP_KEY: &str = "mfa_pending_expires_at";
const PENDING_PURPOSE_KEY: &str = "mfa_pending_purpose";
const TOTP_LIMIT: u32 = 5;
const TOTP_WINDOW_SECS: i64 = 300;
const TOTP_LOCKOUT_SECS: i64 = 300;
const RECOVERY_LIMIT: u32 = 5;
const RECOVERY_LOCKOUT_SECS: i64 = 300;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

pub fn is_enabled(core: &Core, user_id: i64) -> AppResult<bool> {
    Ok(repo::get_mfa(&core.db.lock(), user_id)?.enabled)
}

pub fn status(core: &Core, user_id: i64) -> AppResult<MfaStatus> {
    let conn = core.db.lock();
    let mfa = repo::get_mfa(&conn, user_id)?;
    let (remaining, total) = repo::count_recovery_codes(&conn, user_id)?;
    let pending = repo::get_raw(&conn, PENDING_ENC_KEY)?.is_some();
    let settings = repo::get_app_settings(&conn);
    Ok(MfaStatus {
        enabled: mfa.enabled,
        enrolled_at: mfa.enrolled_at,
        last_verified_at: mfa.last_verified_at,
        remaining_recovery_codes: remaining,
        total_recovery_codes: total,
        pending_enrollment: pending,
        required_for_unlock: settings.require_mfa_for_unlock,
    })
}

fn store_pending(core: &Core, secret: &[u8; totp::TOTP_SECRET_LEN], purpose: &str, minutes: i64) -> AppResult<()> {
    let blob = core.vault.encrypt(secret)?;
    let conn = core.db.lock();
    repo::set_raw(&conn, PENDING_ENC_KEY, &b64().encode(blob))?;
    repo::set_raw(&conn, PENDING_EXP_KEY, &now_plus_minutes(minutes))?;
    repo::set_raw(&conn, PENDING_PURPOSE_KEY, purpose)?;
    Ok(())
}

fn clear_pending(conn: &rusqlite::Connection) {
    let _ = repo::delete_raw(conn, PENDING_ENC_KEY);
    let _ = repo::delete_raw(conn, PENDING_EXP_KEY);
    let _ = repo::delete_raw(conn, PENDING_PURPOSE_KEY);
}

fn build_enrollment(core: &Core, user_id: i64, purpose: &str) -> AppResult<MfaEnrollment> {
    let email = {
        let conn = core.db.lock();
        let user = repo::get_user_by_id(&conn, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        user.email
    };
    let secret = totp::generate_secret();
    let secret_b32 = totp::base32_encode(&secret);
    let url = totp::otpauth_url(&email, &secret_b32);
    let qr_svg = totp::qr_svg(&url)?;
    store_pending(core, &secret, purpose, 10)?;
    Ok(MfaEnrollment {
        secret: secret_b32,
        otpauth_url: url,
        qr_svg,
        account: email,
        issuer: totp::TOTP_ISSUER.to_string(),
    })
}

/// Initial enrollment: requires a verified email address and fresh password
/// re-authentication (docs/SECURITY.md auth matrix).
pub fn begin_enrollment(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<MfaEnrollment> {
    let user = {
        let conn = core.db.lock();
        repo::get_user_by_id(&conn, user_id)?.ok_or_else(|| AppError::NotFound("Account not found.".into()))?
    };
    if !user.email_verified {
        return Err(AppError::Validation(
            "Verify your email address before setting up Google Authenticator.".into(),
        ));
    }
    if authentication_service::normalize_method(&reauth.method)? != "password" {
        return Err(AppError::Validation("Enter your master password to set up Google Authenticator.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, false)?;
    if is_enabled(core, user_id)? {
        return Err(AppError::Validation(
            "Google Authenticator is already enabled. Use 'Replace authenticator' instead.".into(),
        ));
    }
    build_enrollment(core, user_id, "enroll")
}

/// Replace the authenticator: primary auth + current TOTP, then a new secret
/// must be confirmed before it replaces the old one.
pub fn begin_replace(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<MfaEnrollment> {
    if !is_enabled(core, user_id)? {
        return Err(AppError::Validation("Google Authenticator is not enabled.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    build_enrollment(core, user_id, "replace")
}

pub fn cancel_enrollment(core: &Core, _user_id: i64) -> AppResult<()> {
    let conn = core.db.lock();
    clear_pending(&conn);
    Ok(())
}

/// Confirm the pending secret with a valid 6-digit code. On first enrollment
/// this also generates 10 single-use recovery codes, returned exactly once.
pub fn confirm_enrollment(core: &Core, user_id: i64, code: &str) -> AppResult<MfaConfirmResult> {
    let (blob_b64, expires_at, purpose) = {
        let conn = core.db.lock();
        let enc = repo::get_raw(&conn, PENDING_ENC_KEY)?
            .ok_or_else(|| AppError::Validation("No enrollment is in progress. Start again.".into()))?;
        let exp = repo::get_string(&conn, PENDING_EXP_KEY, "");
        let purpose = repo::get_string(&conn, PENDING_PURPOSE_KEY, "enroll");
        (enc, exp, purpose)
    };
    if expires_at.is_empty() || is_expired(&expires_at) {
        let conn = core.db.lock();
        clear_pending(&conn);
        return Err(AppError::Validation("Enrollment expired. Start again.".into()));
    }
    let blob = b64()
        .decode(blob_b64.as_bytes())
        .map_err(|_| AppError::Crypto)?;
    let secret = core.vault.decrypt(&blob)?;
    if secret.len() != totp::TOTP_SECRET_LEN {
        return Err(AppError::Crypto);
    }
    let now = Utc::now().timestamp() as u64;
    let counter = totp::verify_totp(&secret, code, None, now, 1)
        .map_err(|_| AppError::Unauthorized("That code is not valid. Check your authenticator and try again.".into()))?;

    let encrypted = core.vault.encrypt(&secret)?;
    let was_enabled = is_enabled(core, user_id)?;
    let replaced = was_enabled && purpose == "replace";

    let mut plain_codes: Option<Vec<String>> = None;
    let email = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user = repo::get_user_by_id(&tx, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        repo::enable_mfa(&tx, user_id, &encrypted, counter as i64)?;
        if !was_enabled {
            let codes = rc::generate_recovery_codes();
            let hashed: Vec<(String, String)> = codes
                .iter()
                .map(|c| {
                    let salt = rc::generate_salt();
                    let hash = rc::hash_recovery_code(&salt, c);
                    (hash, salt)
                })
                .collect();
            repo::replace_recovery_codes(&tx, user_id, &hashed)?;
            plain_codes = Some(codes);
        }
        clear_pending(&tx);
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: if replaced { "mfa_replaced" } else { "mfa_enrolled" },
                severity: "info",
                description: if replaced {
                    "Google Authenticator was replaced with a new secret."
                } else {
                    "Google Authenticator (TOTP) was enabled."
                },
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        user.email
    };

    if plain_codes.is_some() {
        notification_service::send_security_email(
            core,
            user_id,
            NotifyCategory::Auth,
            "mfa_enrolled",
            "Google Authenticator enabled",
            "Two-factor authentication was enabled for your NEXLOCK account.",
            &[
                format!("Account: {email}"),
                "10 single-use recovery codes were generated. Store them somewhere safe; they are shown only once.".to_string(),
                "MFA is now required for sensitive operations such as changing your password, email, or authenticator.".to_string(),
            ],
            "If you did not make this change, change your password and review your activity log immediately.",
        );
    } else if replaced {
        notification_service::send_security_email(
            core,
            user_id,
            NotifyCategory::Auth,
            "mfa_replaced",
            "Google Authenticator replaced",
            "A new authenticator secret was confirmed for your NEXLOCK account.",
            &[
                format!("Account: {email}"),
                "Your previous authenticator app no longer works for NEXLOCK.".to_string(),
                "Existing recovery codes remain valid.".to_string(),
            ],
            "If you did not make this change, change your password and review your activity log immediately.",
        );
    }

    Ok(MfaConfirmResult {
        enabled: true,
        replaced,
        recovery_codes: plain_codes,
        recovery_in_seconds: 0,
    })
}

/// Disable MFA: requires primary auth + a current TOTP code. Email codes alone
/// can never disable MFA.
pub fn disable_mfa(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    if !is_enabled(core, user_id)? {
        return Err(AppError::Validation("Google Authenticator is not enabled.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let email = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user = repo::get_user_by_id(&tx, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        repo::clear_mfa(&tx, user_id)?;
        clear_pending(&tx);
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "mfa_disabled",
                severity: "warning",
                description: "Google Authenticator (TOTP) was disabled and recovery codes were invalidated.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        user.email
    };
    notification_service::send_security_email(
        core,
        user_id,
        NotifyCategory::Auth,
        "mfa_removed",
        "Google Authenticator disabled",
        "Two-factor authentication was disabled for your NEXLOCK account.",
        &[
            format!("Account: {email}"),
            "All recovery codes were invalidated.".to_string(),
            "Sensitive operations now require only your password or PIN.".to_string(),
        ],
        "If you did not make this change, change your password and re-enable Google Authenticator immediately.",
    );
    Ok(())
}

/// Verify a TOTP code for an MFA-enabled account. Enforces its own lockout and
/// RFC 6238 replay protection (counter must strictly increase).
pub fn verify_totp(core: &Core, user_id: i64, code: &str, source: &str) -> AppResult<()> {
    let mfa = {
        let conn = core.db.lock();
        let st = repo::lockout_state(&conn, LOCAL_ID, &["totp"], TOTP_LIMIT, TOTP_LOCKOUT_SECS, Some(TOTP_WINDOW_SECS))?;
        if st.locked {
            return Err(AppError::RateLimited(format_lockout(st.seconds_remaining)));
        }
        repo::get_mfa(&conn, user_id)?
    };
    if !mfa.enabled {
        return Err(AppError::Validation("Google Authenticator is not enabled.".into()));
    }
    let blob = mfa
        .encrypted_totp_secret
        .clone()
        .ok_or_else(|| AppError::Crypto)?;
    let secret = core.vault.decrypt(&blob)?;
    let now = Utc::now().timestamp().max(0) as u64;

    let result = totp::verify_totp(&secret, code, mfa.last_accepted_counter, now, 1);
    match result {
        Ok(counter) => {
            let mut conn = core.db.lock();
            let tx = conn.transaction()?;
            let advanced = repo::advance_mfa_counter(&tx, user_id, counter as i64)?;
            if !advanced {
                repo::record_attempt(&tx, Some(user_id), LOCAL_ID, "totp", false, source, Some("replay"))?;
                repo::insert_event(
                    &tx,
                    &repo::NewEvent {
                        user_id: Some(user_id),
                        event_type: "mfa_failed",
                        severity: "warning",
                        description: "A reused Google Authenticator code was rejected.",
                        app_id: None,
                        metadata: Some(&format!("{{\"source\":\"{source}\",\"reason\":\"replay\"}}")),
                    },
                )?;
                tx.commit()?;
                return Err(AppError::Unauthorized("This code was already used. Wait for the next code.".into()));
            }
            repo::record_attempt(&tx, Some(user_id), LOCAL_ID, "totp", true, source, None)?;
            repo::insert_event(
                &tx,
                &repo::NewEvent {
                    user_id: Some(user_id),
                    event_type: "mfa_verified",
                    severity: "info",
                    description: "Google Authenticator code verified.",
                    app_id: None,
                    metadata: Some(&format!("{{\"source\":\"{source}\"}}")),
                },
            )?;
            tx.commit()?;
            Ok(())
        }
        Err(err) => {
            let (reason, message) = match err {
                TotpError::Replay => ("replay", "This code was already used. Wait for the next code."),
                TotpError::Invalid => ("invalid", "Invalid authenticator code. Check that your device clock is correct."),
            };
            let conn = core.db.lock();
            repo::record_attempt(&conn, Some(user_id), LOCAL_ID, "totp", false, source, Some(reason))?;
            repo::insert_event(
                &conn,
                &repo::NewEvent {
                    user_id: Some(user_id),
                    event_type: "mfa_failed",
                    severity: "warning",
                    description: if err == TotpError::Replay {
                        "A reused Google Authenticator code was rejected."
                    } else {
                        "An invalid Google Authenticator code was entered."
                    },
                    app_id: None,
                    metadata: Some(&format!("{{\"source\":\"{source}\",\"reason\":\"{reason}\"}}")),
                },
            )?;
            let st = repo::lockout_state(&conn, LOCAL_ID, &["totp"], TOTP_LIMIT, TOTP_LOCKOUT_SECS, Some(TOTP_WINDOW_SECS))?;
            drop(conn);
            if st.locked {
                Err(AppError::RateLimited(format_lockout(st.seconds_remaining)))
            } else {
                Err(AppError::Unauthorized(format!("{message} {} attempt(s) remaining.", st.attempts_remaining)))
            }
        }
    }
}

/// Consume a single-use recovery code. MFA stays enabled.
pub fn use_recovery_code(core: &Core, user_id: i64, code: &str) -> AppResult<()> {
    let normalized = rc::normalize_code(code);
    let record_failure = |reason: &str| -> AppResult<()> {
        let conn = core.db.lock();
        repo::record_attempt(&conn, Some(user_id), LOCAL_ID, "recovery_code", false, "recovery", Some(reason))?;
        repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "login_failed",
                severity: "warning",
                description: "An invalid or already used recovery code was entered.",
                app_id: None,
                metadata: Some("{\"source\":\"recovery\"}"),
            },
        )?;
        Ok(())
    };

    {
        let conn = core.db.lock();
        let st = repo::lockout_state(&conn, LOCAL_ID, &["recovery_code"], RECOVERY_LIMIT, RECOVERY_LOCKOUT_SECS, None)?;
        if st.locked {
            return Err(AppError::RateLimited(format_lockout(st.seconds_remaining)));
        }
    }
    if !rc::is_plausible_code(&normalized) {
        record_failure("malformed")?;
        let st = {
            let conn = core.db.lock();
            repo::lockout_state(&conn, LOCAL_ID, &["recovery_code"], RECOVERY_LIMIT, RECOVERY_LOCKOUT_SECS, None)?
        };
        return Err(AppError::Unauthorized(format!(
            "That recovery code is not valid. {} attempt(s) remaining.",
            st.attempts_remaining
        )));
    }

    let codes = {
        let conn = core.db.lock();
        repo::list_unused_recovery_codes(&conn, user_id)?
    };
    let mut matched_id: Option<i64> = None;
    for (id, hash, salt) in &codes {
        let candidate = rc::hash_recovery_code(salt, &normalized);
        if constant_time_eq(&candidate, hash) {
            matched_id = Some(*id);
            break;
        }
    }

    if let Some(id) = matched_id {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let consumed = repo::mark_recovery_code_used(&tx, id)?;
        if !consumed {
            return Err(AppError::Unauthorized("That recovery code was already used.".into()));
        }
        repo::record_attempt(&tx, Some(user_id), LOCAL_ID, "recovery_code", true, "recovery", None)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "recovery_code_used",
                severity: "warning",
                description: "A single-use recovery code was used. Google Authenticator remains enabled.",
                app_id: None,
                metadata: Some("{\"source\":\"recovery\"}"),
            },
        )?;
        tx.commit()?;
        return Ok(());
    }

    record_failure("invalid")?;
    let st = {
        let conn = core.db.lock();
        repo::lockout_state(&conn, LOCAL_ID, &["recovery_code"], RECOVERY_LIMIT, RECOVERY_LOCKOUT_SECS, None)?
    };
    if st.locked {
        Err(AppError::RateLimited(format_lockout(st.seconds_remaining)))
    } else {
        Err(AppError::Unauthorized(format!(
            "That recovery code is not valid. {} attempt(s) remaining.",
            st.attempts_remaining
        )))
    }
}

/// Regenerate recovery codes: primary auth + current TOTP. Old codes are
/// invalidated atomically.
pub fn regenerate_recovery_codes(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<RecoveryCodesResult> {
    if !is_enabled(core, user_id)? {
        return Err(AppError::Validation("Enable Google Authenticator before generating recovery codes.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let codes = rc::generate_recovery_codes();
    let hashed: Vec<(String, String)> = codes
        .iter()
        .map(|c| {
            let salt = rc::generate_salt();
            (rc::hash_recovery_code(&salt, c), salt)
        })
        .collect();
    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::replace_recovery_codes(&tx, user_id, &hashed)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "recovery_codes_regenerated",
                severity: "info",
                description: "New recovery codes were generated. Previous codes no longer work.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    notification_service::send_security_email(
        core,
        user_id,
        NotifyCategory::Auth,
        "recovery_codes_regenerated",
        "Recovery codes regenerated",
        "New single-use recovery codes were generated for your NEXLOCK account.",
        &["All previously generated recovery codes no longer work.".to_string()],
        "If you did not make this change, change your password and review your activity log immediately.",
    );
    Ok(RecoveryCodesResult { codes })
}

pub fn recovery_code_history(core: &Core, user_id: i64) -> AppResult<Vec<RecoveryCodeHistoryItem>> {
    let conn = core.db.lock();
    repo::recovery_code_batches(&conn, user_id)
}

/// Recent MFA-related events for the Google MFA page.
pub fn mfa_events(core: &Core, user_id: i64, limit: i64) -> AppResult<Vec<SecurityEvent>> {
    let conn = core.db.lock();
    let events = repo::events_by_types(
        &conn,
        &["mfa_verified", "mfa_failed", "mfa_enrolled", "mfa_replaced", "mfa_disabled", "recovery_code_used", "recovery_codes_regenerated"],
        limit,
    )?;
    Ok(events.into_iter().filter(|e| e.user_id == Some(user_id) || e.user_id.is_none()).collect())
}

/// Seconds until the current TOTP step ends (for UI countdowns).
pub fn totp_seconds_remaining() -> u64 {
    totp::seconds_remaining(Utc::now().timestamp().max(0) as u64)
}

/// Pending enrollment expiry helper for UI countdowns.
pub fn pending_seconds_remaining(core: &Core) -> i64 {
    let conn = core.db.lock();
    let exp = repo::get_string(&conn, PENDING_EXP_KEY, "");
    if exp.is_empty() {
        0
    } else {
        seconds_until(&exp)
    }
}

/// Exposed for tests: compute the current code from an encrypted-secret row.
pub fn current_code_for_test(core: &Core, user_id: i64) -> AppResult<String> {
    let mfa = repo::get_mfa(&core.db.lock(), user_id)?;
    let blob = mfa.encrypted_totp_secret.ok_or(AppError::Crypto)?;
    let secret = core.vault.decrypt(&blob)?;
    Ok(totp::totp_at(&secret, Utc::now().timestamp().max(0) as u64))
}

/// Rate limiter helper used in tests.
pub fn totp_lockout_state(core: &Core) -> AppResult<bool> {
    let conn = core.db.lock();
    Ok(repo::lockout_state(&conn, LOCAL_ID, &["totp"], TOTP_LIMIT, TOTP_LOCKOUT_SECS, Some(TOTP_WINDOW_SECS))?.locked)
}

#[allow(dead_code)]
fn _unused(_: &rate_limiter::LockoutStatus) {}
