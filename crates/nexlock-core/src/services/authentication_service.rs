//! Local authentication: primary credentials (password / PIN / Windows Hello),
//! lockout, sessions, and the `bootstrap` snapshot used before sign-in.
//! Everything here works fully offline against SQLite.

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::email::smtp::smtp_configured;
use crate::errors::{AppError, AppResult};
use crate::security::encryption::{random_token_hex, sha256_hex};
use crate::security::password;
use crate::security::pin as pin_sec;
use crate::security::rate_limiter::{self, LockoutStatus};
use crate::services::{mfa_service, monitoring_service};
use crate::util::{is_expired, now_plus_minutes};
use crate::windows::windows_hello;
use crate::Core;

pub const PRIMARY_METHODS: &[&str] = &["password", "pin", "hello"];
/// Rate-limit identifier for the single local account. Constant so changing
/// the registered email can never reset persisted lockouts.
pub const LOCAL_ID: &str = "local";

pub fn normalize_method(method: &str) -> AppResult<&'static str> {
    match method.trim().to_ascii_lowercase().as_str() {
        "password" => Ok("password"),
        "pin" => Ok("pin"),
        "hello" | "windows_hello" | "windowshello" => Ok("hello"),
        other => Err(AppError::Validation(format!("Unsupported authentication method: {other}"))),
    }
}

fn primary_lockout_with(conn: &rusqlite::Connection) -> AppResult<(LockoutStatus, AppSettings)> {
    let settings = repo::get_app_settings(conn);
    let lockout_secs = settings.lockout_duration_minutes * 60;
    let st = repo::lockout_state(
        conn,
        LOCAL_ID,
        PRIMARY_METHODS,
        settings.failed_attempt_limit as u32,
        lockout_secs,
        Some(lockout_secs),
    )?;
    Ok((st, settings))
}

/// Current lockout state for primary credentials.
pub fn primary_lockout(core: &Core) -> LockoutStatus {
    let conn = core.db.lock();
    primary_lockout_with(&conn)
        .map(|(st, _)| st)
        .unwrap_or(LockoutStatus {
            locked: false,
            seconds_remaining: 0,
            failures: 0,
            attempts_remaining: 5,
        })
}

/// Clear an active primary-credential lockout after verifying an independent
/// secondary factor (`totp`, `recovery_code`, or `hello`). Works fully offline.
/// Never allows clearing a lockout with the same password/PIN that was locked out.
pub fn reset_lockout_with_factor(core: &Core, method: &str, code: &str) -> AppResult<()> {
    let user = {
        let conn = core.db.lock();
        repo::get_user(&conn)?
            .ok_or_else(|| AppError::NotFound("No NEXLOCK account exists yet.".into()))?
    };
    let normalized = method.trim().to_ascii_lowercase();
    let label = match normalized.as_str() {
        "totp" | "mfa" | "google_auth" => {
            if !mfa_service::is_enabled(core, user.id)? {
                return Err(AppError::Validation(
                    "Google Authenticator is not enabled on this account.".into(),
                ));
            }
            let trimmed = code.trim();
            if trimmed.is_empty() {
                return Err(AppError::Validation(
                    "Enter the 6-digit code from Google Authenticator.".into(),
                ));
            }
            mfa_service::verify_totp(core, user.id, trimmed, "lockout_reset")?;
            "Google Authenticator"
        }
        "recovery_code" | "recovery" => {
            if !mfa_service::is_enabled(core, user.id)? {
                return Err(AppError::Validation(
                    "Recovery codes are not enabled on this account.".into(),
                ));
            }
            let trimmed = code.trim();
            if trimmed.is_empty() {
                return Err(AppError::Validation("Enter a single-use recovery code.".into()));
            }
            mfa_service::use_recovery_code(core, user.id, trimmed)?;
            "a recovery code"
        }
        "hello" | "windows_hello" => {
            let enabled = {
                let conn = core.db.lock();
                repo::get_auth_method(&conn, user.id, "windows_hello")?
                    .map(|m| m.enabled)
                    .unwrap_or(false)
            };
            if !enabled {
                return Err(AppError::Validation(
                    "Windows Hello is not enabled on this account.".into(),
                ));
            }
            if !windows_hello::request_verification("Reset NEXLOCK lockout timer") {
                return Err(AppError::Unauthorized(
                    "Windows Hello verification failed or was cancelled.".into(),
                ));
            }
            "Windows Hello"
        }
        _ => {
            return Err(AppError::Validation(
                "Choose Google Authenticator, a recovery code, or Windows Hello to reset the lockout timer.".into(),
            ));
        }
    };

    let conn = core.db.lock();
    repo::record_attempt(
        &conn,
        Some(user.id),
        LOCAL_ID,
        "password",
        true,
        "lockout_reset",
        Some("lockout_cleared"),
    )?;
    repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id: Some(user.id),
            event_type: "auth_lockout_reset",
            severity: "info",
            description: &format!("Authentication lockout timer was reset using {label}."),
            app_id: None,
            metadata: Some(&format!("{{\"method\":\"{normalized}\"}}")),
        },
    )?;
    Ok(())
}

fn locked_error(st: &LockoutStatus) -> AppError {
    AppError::RateLimited(rate_limiter::format_lockout(st.seconds_remaining))
}

/// Verify a primary credential (password, PIN, or Windows Hello), record the
/// attempt, and enforce lockout. Never holds the database lock while the
/// Windows Hello prompt is visible.
pub fn authenticate_primary(core: &Core, method: &str, credential: &str, source: &str) -> AppResult<User> {
    authenticate_primary_ex(core, method, credential, source, true)
}

pub fn authenticate_primary_ex(
    core: &Core,
    method: &str,
    credential: &str,
    source: &str,
    log_success_event: bool,
) -> AppResult<User> {
    let method = normalize_method(method)?;

    // Phase 1: pre-checks under the DB lock.
    let user = {
        let conn = core.db.lock();
        let (st, _settings) = primary_lockout_with(&conn)?;
        if st.locked {
            return Err(locked_error(&st));
        }
        let user = repo::get_user(&conn)?.ok_or_else(|| AppError::NotFound("No NEXLOCK account exists yet.".into()))?;
        match method {
            "pin" => {
                let m = repo::get_auth_method(&conn, user.id, "pin")?;
                match m {
                    Some(m) if m.enabled && m.secret_hash.is_some() => {}
                    _ => return Err(AppError::Validation("PIN is not configured. Use your master password instead.".into())),
                }
            }
            "hello" => {
                let m = repo::get_auth_method(&conn, user.id, "windows_hello")?;
                match m {
                    Some(m) if m.enabled => {}
                    _ => return Err(AppError::Validation("Windows Hello is not enabled in NEXLOCK.".into())),
                }
            }
            _ => {}
        }
        user
    };

    // Phase 2: verification (outside the DB lock; Windows Hello may show UI).
    let verified = match method {
        "password" => {
            let hash = {
                let conn = core.db.lock();
                repo::get_user_by_id(&conn, user.id)?.map(|u| u.password_hash).unwrap_or_default()
            };
            password::verify_secret(credential, &hash)
        }
        "pin" => {
            let hash = {
                let conn = core.db.lock();
                repo::get_auth_method(&conn, user.id, "pin")?.and_then(|m| m.secret_hash)
            };
            hash.map(|h| pin_sec::verify_pin(credential, &h)).unwrap_or(false)
        }
        "hello" => windows_hello::request_verification("Unlock NEXLOCK"),
        _ => false,
    };

    // Phase 3: persist attempt + events.
    let mut suspicious_description: Option<String> = None;
    let mut intruder_trigger: Option<(usize, String)> = None;
    {
        let conn = core.db.lock();
        let (_, settings) = primary_lockout_with(&conn)?;
        let fail_reason = match method {
            "password" => Some("bad_password"),
            "pin" => Some("bad_pin"),
            _ => Some("hello_failed"),
        };
        repo::record_attempt(&conn, Some(user.id), LOCAL_ID, method, verified, source, if verified { None } else { fail_reason })?;

        if verified {
            if log_success_event {
                let (ev, desc) = match method {
                    "password" => ("login_success", "Unlocked NEXLOCK with the master password."),
                    "pin" => ("login_success", "Unlocked NEXLOCK with the PIN."),
                    _ => ("hello_verified", "Verified identity with Windows Hello."),
                };
                repo::insert_event(
                    &conn,
                    &repo::NewEvent {
                        user_id: Some(user.id),
                        event_type: ev,
                        severity: "info",
                        description: desc,
                        app_id: None,
                        metadata: Some(&format!("{{\"source\":\"{source}\"}}")),
                    },
                )?;
            }
        } else {
            let (ev, desc) = match method {
                "password" => ("login_failed", "Failed master password attempt."),
                "pin" => ("pin_failed", "Failed PIN attempt."),
                _ => ("hello_failed", "Windows Hello verification failed or was cancelled."),
            };
            repo::insert_event(
                &conn,
                &repo::NewEvent {
                    user_id: Some(user.id),
                    event_type: ev,
                    severity: "warning",
                    description: desc,
                    app_id: None,
                    metadata: Some(&format!("{{\"source\":\"{source}\"}}")),
                },
            )?;
            let (st, _) = primary_lockout_with(&conn)?;
            if st.locked {
                // Log the lockout transition once (when the newest failure caused it).
                let just_locked = repo::events_by_types(&conn, &["auth_locked_out"], 1)?
                    .first()
                    .map(|e| crate::util::seconds_since(&e.created_at) > 5)
                    .unwrap_or(true);
                if just_locked {
                    repo::insert_event(
                        &conn,
                        &repo::NewEvent {
                            user_id: Some(user.id),
                            event_type: "auth_locked_out",
                            severity: "critical",
                            description: &format!(
                                "Too many failed authentication attempts. Locked for {} minute(s).",
                                settings.lockout_duration_minutes
                            ),
                            app_id: None,
                            metadata: Some(&format!("{{\"source\":\"{source}\"}}")),
                        },
                    )?;
                }
                if settings.intruder_capture_enabled && st.failures >= settings.intruder_capture_threshold {
                    suspicious_description = Some(format!("{} consecutive failed authentication attempts.", st.failures));
                }
            }
            if settings.intruder_capture_enabled && st.failures >= settings.intruder_capture_threshold {
                let reason = format!(
                    "{} failed attempt(s) via {} ({})",
                    st.failures, method, source
                );
                intruder_trigger = Some((settings.intruder_retention_limit as usize, reason));
            }
        }
    }

    let will_capture_intruder = intruder_trigger.is_some();
    if let Some((retention_limit, reason)) = intruder_trigger {
        crate::windows::intruder_capture::capture_intruder_async(
            &core.data_dir,
            Some(user.id),
            reason,
            retention_limit,
        );
    }

    if let Some(desc) = suspicious_description {
        if will_capture_intruder && smtp_configured(core) {
            // Record the suspicious-activity event here; the intruder capture
            // thread sends the single alert email (with JPEG photo attached).
            let conn = core.db.lock();
            let _ = repo::insert_event(
                &conn,
                &repo::NewEvent {
                    user_id: Some(user.id),
                    event_type: "suspicious_activity",
                    severity: "critical",
                    description: &desc,
                    app_id: None,
                    metadata: Some("{\"source\":\"auth_monitor\"}"),
                },
            );
        } else {
            monitoring_service::handle_suspicious_activity(core, Some(user.id), &desc);
        }
    }

    if verified {
        Ok(user)
    } else {
        let st = primary_lockout(core);
        if st.locked {
            Err(locked_error(&st))
        } else {
            Err(AppError::Unauthorized(format!(
                "Incorrect credentials. {} attempt(s) remaining.",
                st.attempts_remaining
            )))
        }
    }
}

/// Re-authenticate for a sensitive operation. `need_totp` should be true when
/// the account has MFA enabled (the matrix in docs/SECURITY.md).
pub fn verify_reauth(core: &Core, user_id: i64, reauth: &ReauthInput, need_totp: bool) -> AppResult<()> {
    let user = authenticate_primary_ex(core, &reauth.method, &reauth.credential, "reauth", false)?;
    if user.id != user_id {
        return Err(AppError::Unauthorized("Session does not match the local account.".into()));
    }
    if need_totp && mfa_service::is_enabled(core, user_id)? {
        let code = reauth.totp.as_deref().unwrap_or("").trim();
        if code.is_empty() {
            return Err(AppError::Unauthorized("Enter your Google Authenticator code to continue.".into()));
        }
        mfa_service::verify_totp(core, user_id, code, "reauth")?;
    }
    Ok(())
}

/// True when the account has MFA enabled (used to decide whether a TOTP code
/// is required alongside primary re-authentication).
pub fn mfa_enabled(core: &Core, user_id: i64) -> AppResult<bool> {
    Ok(repo::get_mfa(&core.db.lock(), user_id)?.enabled)
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

pub fn create_session(core: &Core, user_id: i64, device_label: &str) -> AppResult<(String, String)> {
    let token = random_token_hex();
    let token_hash = sha256_hex(token.as_bytes());
    let conn = core.db.lock();
    let settings = repo::get_app_settings(&conn);
    let expires_at = now_plus_minutes(settings.session_timeout_minutes);
    repo::create_session(&conn, user_id, &token_hash, device_label, &expires_at)?;
    Ok((token, expires_at))
}

/// Validate a session token; slides the expiry window forward on activity.
/// Returns the session row and the owning user when valid.
pub fn validate_session(core: &Core, token: &str) -> AppResult<Option<(SessionRow, User)>> {
    if token.trim().is_empty() {
        return Ok(None);
    }
    let token_hash = sha256_hex(token.trim().as_bytes());
    let conn = core.db.lock();
    let Some((session, user)) = repo::get_session_user(&conn, &token_hash)? else {
        return Ok(None);
    };
    if session.revoked_at.is_some() || is_expired(&session.expires_at) {
        return Ok(None);
    }
    let settings = repo::get_app_settings(&conn);
    let new_expiry = now_plus_minutes(settings.session_timeout_minutes);
    repo::touch_session(&conn, session.id, &new_expiry)?;
    let mut session = session;
    session.expires_at = new_expiry;
    session.last_seen_at = crate::util::now_iso();
    session.active = true;
    Ok(Some((session, user)))
}

pub fn revoke_session_by_token(core: &Core, token: &str) -> AppResult<()> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let conn = core.db.lock();
    repo::revoke_session_by_hash(&conn, &token_hash)?;
    Ok(())
}

pub fn list_sessions(core: &Core, user_id: i64, current_session_id: Option<i64>) -> AppResult<Vec<SessionRow>> {
    let conn = core.db.lock();
    repo::list_sessions(&conn, user_id, current_session_id)
}

/// Revoke one session by id (cannot revoke a session that is not yours).
pub fn revoke_session(core: &Core, user_id: i64, session_id: i64) -> AppResult<()> {
    let conn = core.db.lock();
    let changed = repo::revoke_session_by_id(&conn, user_id, session_id)?;
    if !changed {
        return Err(AppError::NotFound("That session is already inactive.".into()));
    }
    repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id: Some(user_id),
            event_type: "session_revoked",
            severity: "info",
            description: "A signed-in session was revoked.",
            app_id: None,
            metadata: None,
        },
    )?;
    Ok(())
}

pub fn revoke_other_sessions(core: &Core, user_id: i64, current_session_id: i64) -> AppResult<usize> {
    let conn = core.db.lock();
    let n = repo::revoke_other_sessions(&conn, user_id, current_session_id)?;
    repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id: Some(user_id),
            event_type: "session_revoked",
            severity: "info",
            description: &format!("{n} other session(s) were revoked."),
            app_id: None,
            metadata: None,
        },
    )?;
    Ok(n)
}

// ---------------------------------------------------------------------------
// login + bootstrap
// ---------------------------------------------------------------------------

/// Complete sign-in: primary credential, optional TOTP (when the
/// "Require MFA for app unlock" setting is on), then create a session.
pub fn login(
    core: &Core,
    method: &str,
    credential: &str,
    totp_code: Option<&str>,
    source: &str,
    device_label: &str,
) -> AppResult<LoginResult> {
    let user = authenticate_primary(core, method, credential, source)?;
    let mfa_row = repo::get_mfa(&core.db.lock(), user.id)?;
    let settings = repo::get_app_settings(&core.db.lock());
    if mfa_row.enabled && settings.require_mfa_for_unlock {
        let code = totp_code.unwrap_or("").trim();
        if code.is_empty() {
            return Err(AppError::Unauthorized("Enter your Google Authenticator code to finish unlocking.".into()));
        }
        mfa_service::verify_totp(core, user.id, code, source)?;
    }
    let (session_token, expires_at) = create_session(core, user.id, device_label)?;
    Ok(LoginResult {
        session_token,
        expires_at,
        email: user.email,
        email_verified: user.email_verified,
        mfa_enabled: mfa_row.enabled,
        email_configured: smtp_configured(core),
    })
}

/// Snapshot of account state exposed before authentication. Contains no secrets.
pub fn bootstrap(core: &Core, app_version: &str) -> AppResult<BootstrapState> {
    let conn = core.db.lock();
    let user = repo::get_user(&conn)?;
    let public = repo::public_settings(&conn);
    let settings = repo::get_app_settings(&conn);
    let mut state = BootstrapState {
        has_account: user.is_some(),
        email: user.as_ref().map(|u| u.email.clone()),
        email_verified: user.as_ref().map(|u| u.email_verified).unwrap_or(false),
        pending_email: None,
        public_settings: public,
        app_version: app_version.to_string(),
        hello_available: false,
        agent_running: false,
        mfa_enabled: false,
        pin_enabled: false,
        hello_enabled: false,
        recovery_flow_available: false,
        mfa_required_for_unlock: false,
        smtp_configured: false,
        smtp_skipped: false,
        cloud_enabled: repo::get_bool(&conn, "cloud_enabled", false),
        cloud_signed_in: repo::get_raw(&conn, "cloud_refresh_token_enc")?.is_some(),
    };
    if let Some(user) = user {
        state.pending_email = repo::latest_email_change(&conn, user.id)?.map(|r| r.new_email);
        state.pin_enabled = repo::get_auth_method(&conn, user.id, "pin")?
            .map(|m| m.enabled && m.secret_hash.is_some())
            .unwrap_or(false);
        state.hello_enabled = repo::get_auth_method(&conn, user.id, "windows_hello")?
            .map(|m| m.enabled)
            .unwrap_or(false);
        state.mfa_enabled = repo::get_mfa(&conn, user.id)?.enabled;
        state.mfa_required_for_unlock = state.mfa_enabled && settings.require_mfa_for_unlock;
    }
    drop(conn);
    state.hello_available = windows_hello::is_available();
    state.smtp_configured = smtp_configured(core);
    state.smtp_skipped = !state.smtp_configured && crate::email::smtp::smtp_skipped(core);
    state.recovery_flow_available = state.smtp_configured && state.has_account;
    Ok(state)
}

/// Convenience used by commands: does the account have MFA enabled?
pub fn account_mfa_enabled(core: &Core) -> AppResult<bool> {
    let conn = core.db.lock();
    match repo::get_user(&conn)? {
        Some(u) => Ok(repo::get_mfa(&conn, u.id)?.enabled),
        None => Ok(false),
    }
}

/// Used by notification email helper to find the account email.
pub fn account_email(core: &Core, user_id: i64) -> AppResult<Option<String>> {
    Ok(repo::get_user_by_id(&core.db.lock(), user_id)?.map(|u| u.email))
}

// ---------------------------------------------------------------------------
// Uninstall authorization gate (offline-first: primary + MFA, optional email)
// ---------------------------------------------------------------------------

const UNINSTALL_CODE_HASH_KEY: &str = "uninstall_code_hash";
const UNINSTALL_CODE_EXPIRES_KEY: &str = "uninstall_code_expires_at";
const UNINSTALL_CODE_ATTEMPTS_KEY: &str = "uninstall_code_attempts";
const UNINSTALL_CODE_SENT_KEY: &str = "uninstall_code_sent_at";
const UNINSTALL_CODE_MAX_ATTEMPTS: i64 = 5;

pub fn uninstall_auth_info(core: &Core) -> AppResult<UninstallAuthInfo> {
    let conn = core.db.lock();
    let user = repo::get_user(&conn)?;
    let settings = repo::get_app_settings(&conn);
    let (mfa_enabled, pin_enabled, hello_enabled) = match &user {
        Some(u) => (
            repo::get_mfa(&conn, u.id)?.enabled,
            repo::get_auth_method(&conn, u.id, "pin")?
                .map(|m| m.enabled && m.secret_hash.is_some())
                .unwrap_or(false),
            repo::get_auth_method(&conn, u.id, "windows_hello")?
                .map(|m| m.enabled)
                .unwrap_or(false),
        ),
        None => (false, false, false),
    };
    drop(conn);
    let smtp = smtp_configured(core);
    let has_account = user.is_some();
    Ok(UninstallAuthInfo {
        has_account,
        email: user.map(|u| u.email),
        mfa_enabled,
        pin_enabled,
        hello_enabled,
        hello_available: windows_hello::is_available(),
        email_required: has_account && settings.require_email_for_uninstall && smtp,
        smtp_configured: smtp,
    })
}

pub fn send_uninstall_email_code(core: &Core) -> AppResult<EmailVerificationResult> {
    use crate::email::{smtp, templates};
    use crate::security::email_tokens as et;
    use crate::util::{now_iso, seconds_since};

    let (user, settings) = {
        let conn = core.db.lock();
        let user = repo::get_user(&conn)?
            .ok_or_else(|| AppError::NotFound("No NEXLOCK account exists yet.".into()))?;
        let settings = repo::get_app_settings(&conn);
        if let Some(sent_at) = repo::get_raw(&conn, UNINSTALL_CODE_SENT_KEY)? {
            let elapsed = seconds_since(&sent_at);
            if elapsed < settings.resend_cooldown_seconds {
                let wait = settings.resend_cooldown_seconds - elapsed;
                return Err(AppError::RateLimited(format!(
                    "Wait {wait}s before requesting another code."
                )));
            }
        }
        (user, settings)
    };
    if !smtp_configured(core) {
        return Err(AppError::Email(
            "Email delivery (SMTP) is not configured on this computer.".into(),
        ));
    }

    let code = et::generate_email_code();
    let code_hash = et::hash_email_code(core.vault.pepper(), &code);
    let expires_minutes = settings.email_code_expiry_minutes.clamp(5, 60);
    let expires_at = now_plus_minutes(expires_minutes);
    {
        let conn = core.db.lock();
        repo::set_raw(&conn, UNINSTALL_CODE_HASH_KEY, &code_hash)?;
        repo::set_raw(&conn, UNINSTALL_CODE_EXPIRES_KEY, &expires_at)?;
        repo::set_i64(&conn, UNINSTALL_CODE_ATTEMPTS_KEY, 0)?;
        repo::set_raw(&conn, UNINSTALL_CODE_SENT_KEY, &now_iso())?;
    }

    let lines = vec![
        format!("Uninstall verification code: {code}"),
        format!("This code expires in {expires_minutes} minutes."),
        format!("Account: {}", user.email),
    ];
    let content = templates::notification_email(
        "NEXLOCK uninstall verification code",
        "Someone requested to uninstall NEXLOCK from your Windows computer. Enter the code below to authorize uninstalling.",
        &lines,
        "If you did not start this uninstall, someone may have access to your computer. Do not share this code.",
    );
    let outcome = smtp::send_and_record(
        core,
        Some(user.id),
        "uninstall_verification",
        &user.email,
        &content.subject,
        &content.text,
        &content.html,
    );
    Ok(EmailVerificationResult {
        email_sent: outcome.sent,
        send_error: outcome.error,
        resend_in_seconds: settings.resend_cooldown_seconds,
    })
}

fn verify_uninstall_email_code(core: &Core, code: &str) -> AppResult<()> {
    use crate::security::email_tokens as et;

    let normalized = et::normalize_email_code(code);
    if !et::is_valid_code_shape(&normalized) {
        return Err(AppError::Validation(
            "Enter the 6-digit uninstall code sent to your email.".into(),
        ));
    }
    let conn = core.db.lock();
    let stored_hash = repo::get_raw(&conn, UNINSTALL_CODE_HASH_KEY)?
        .ok_or_else(|| AppError::Unauthorized("Request an email verification code first.".into()))?;
    let expires_at = repo::get_raw(&conn, UNINSTALL_CODE_EXPIRES_KEY)?.unwrap_or_default();
    if is_expired(&expires_at) {
        return Err(AppError::Unauthorized(
            "That verification code has expired. Request a new one.".into(),
        ));
    }
    let attempts = repo::get_i64(&conn, UNINSTALL_CODE_ATTEMPTS_KEY, 0);
    if attempts >= UNINSTALL_CODE_MAX_ATTEMPTS {
        return Err(AppError::RateLimited(
            "Too many wrong email codes. Request a new code.".into(),
        ));
    }
    let candidate = et::hash_email_code(core.vault.pepper(), &normalized);
    if !et::constant_time_eq(&stored_hash, &candidate) {
        let next = attempts + 1;
        repo::set_i64(&conn, UNINSTALL_CODE_ATTEMPTS_KEY, next)?;
        let left = (UNINSTALL_CODE_MAX_ATTEMPTS - next).max(0);
        return Err(AppError::Unauthorized(format!(
            "Incorrect email code. {left} attempt(s) remaining."
        )));
    }
    // Single-use: clear stored code after successful verification.
    let _ = repo::delete_raw(&conn, UNINSTALL_CODE_HASH_KEY);
    let _ = repo::delete_raw(&conn, UNINSTALL_CODE_EXPIRES_KEY);
    let _ = repo::delete_raw(&conn, UNINSTALL_CODE_ATTEMPTS_KEY);
    let _ = repo::delete_raw(&conn, UNINSTALL_CODE_SENT_KEY);
    Ok(())
}

/// Authorize uninstalling NEXLOCK:
/// - No local account -> allow immediately.
/// - Primary credential (password / PIN / Windows Hello) required.
/// - If Google MFA is enabled -> valid TOTP or single-use recovery code required.
/// - If `require_email_for_uninstall` is enabled AND SMTP is configured -> email code required.
pub fn authorize_uninstall(
    core: &Core,
    method: &str,
    credential: &str,
    totp: Option<&str>,
    recovery_code: Option<&str>,
    email_code: Option<&str>,
) -> AppResult<()> {
    let has_account = { repo::get_user(&core.db.lock())?.is_some() };
    if !has_account {
        return Ok(());
    }

    let user = match authenticate_primary_ex(core, method, credential, "uninstall_auth", false) {
        Ok(u) => u,
        Err(e) => {
            log_uninstall_event(core, None, "uninstall_denied", "warning", "Uninstall denied: primary authentication failed.");
            return Err(e);
        }
    };

    if mfa_service::is_enabled(core, user.id)? {
        let rc = recovery_code.unwrap_or("").trim();
        let tc = totp.unwrap_or("").trim();
        let mfa_res = if !rc.is_empty() {
            mfa_service::use_recovery_code(core, user.id, rc)
        } else if !tc.is_empty() {
            mfa_service::verify_totp(core, user.id, tc, "uninstall_auth")
        } else {
            Err(AppError::Unauthorized(
                "Enter your Google Authenticator code (or a recovery code) to uninstall.".into(),
            ))
        };
        if let Err(e) = mfa_res {
            log_uninstall_event(core, Some(user.id), "uninstall_denied", "warning", "Uninstall denied: MFA verification failed.");
            return Err(e);
        }
    }

    let email_required_setting = {
        let conn = core.db.lock();
        repo::get_app_settings(&conn).require_email_for_uninstall
    };
    let email_required = email_required_setting && smtp_configured(core);
    if email_required {
        let code = email_code.unwrap_or("").trim();
        if let Err(e) = verify_uninstall_email_code(core, code) {
            log_uninstall_event(core, Some(user.id), "uninstall_denied", "warning", "Uninstall denied: email verification failed.");
            return Err(e);
        }
    }

    log_uninstall_event(
        core,
        Some(user.id),
        "uninstall_authorized",
        "warning",
        "Uninstalling NEXLOCK was authorized.",
    );
    Ok(())
}

fn log_uninstall_event(core: &Core, user_id: Option<i64>, event_type: &str, severity: &str, desc: &str) {
    let conn = core.db.lock();
    let _ = repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id,
            event_type,
            severity,
            description: desc,
            app_id: None,
            metadata: None,
        },
    );
}

/// Authorize quitting NEXLOCK from the system tray (whether the dashboard is
/// currently locked or unlocked):
/// - No local account -> allow immediately.
/// - Primary credential (password / PIN / Windows Hello) required.
/// - If Google MFA is enabled -> valid TOTP or single-use recovery code required.
pub fn authorize_quit(
    core: &Core,
    method: &str,
    credential: &str,
    totp: Option<&str>,
    recovery_code: Option<&str>,
) -> AppResult<()> {
    let has_account = { repo::get_user(&core.db.lock())?.is_some() };
    if !has_account {
        return Ok(());
    }

    let user = match authenticate_primary_ex(core, method, credential, "quit_auth", false) {
        Ok(u) => u,
        Err(e) => {
            log_uninstall_event(core, None, "quit_denied", "warning", "Quit denied: primary authentication failed.");
            return Err(e);
        }
    };

    if mfa_service::is_enabled(core, user.id)? {
        let rc = recovery_code.unwrap_or("").trim();
        let tc = totp.unwrap_or("").trim();
        let mfa_res = if !rc.is_empty() {
            mfa_service::use_recovery_code(core, user.id, rc)
        } else if !tc.is_empty() {
            mfa_service::verify_totp(core, user.id, tc, "quit_auth")
        } else {
            Err(AppError::Unauthorized(
                "Enter your Google Authenticator code (or a recovery code) to quit.".into(),
            ))
        };
        if let Err(e) = mfa_res {
            log_uninstall_event(core, Some(user.id), "quit_denied", "warning", "Quit denied: MFA verification failed.");
            return Err(e);
        }
    }

    log_uninstall_event(
        core,
        Some(user.id),
        "quit_authorized",
        "warning",
        "Quitting NEXLOCK from the system tray was authorized.",
    );
    Ok(())
}
