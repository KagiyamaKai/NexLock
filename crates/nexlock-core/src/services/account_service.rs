//! Account security operations: password, PIN, Windows Hello, and settings.
//! Every sensitive change follows the matrix in docs/SECURITY.md: fresh
//! primary re-authentication, plus a TOTP code whenever MFA is enabled.

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::errors::{AppError, AppResult};
use crate::security::password;
use crate::security::pin as pin_sec;
use crate::services::authentication_service::{self, PRIMARY_METHODS};
use crate::services::notification_service::{self, NotifyCategory};
use crate::windows::windows_hello;
use crate::Core;

fn send_auth_notice(core: &Core, user_id: i64, notification_type: &str, title: &str, intro: &str, lines: &[String]) {
    notification_service::send_security_email(
        core,
        user_id,
        NotifyCategory::Auth,
        notification_type,
        title,
        intro,
        lines,
        "If you did not make this change, change your password and review your activity log immediately.",
    );
}

fn is_known_method(method: &str) -> bool {
    PRIMARY_METHODS.contains(&method)
}

// ---------------------------------------------------------------------------
// Password
// ---------------------------------------------------------------------------

/// Change the master password. Requires the current password and, when MFA is
/// enabled, a current TOTP code. Other sessions are revoked.
pub fn change_password(
    core: &Core,
    user_id: i64,
    current_session_id: Option<i64>,
    input: &PasswordChangeInput,
) -> AppResult<()> {
    let user = {
        let conn = core.db.lock();
        repo::get_user_by_id(&conn, user_id)?.ok_or_else(|| AppError::NotFound("Account not found.".into()))?
    };
    // Fresh verification of the current password (records the attempt and
    // respects the persisted lockout).
    authentication_service::authenticate_primary_ex(core, "password", &input.current_password, "password_change", false)?;
    if input.new_password == input.current_password {
        return Err(AppError::Validation("Choose a new password that is different from the current one.".into()));
    }
    if input.new_password != input.confirm_password {
        return Err(AppError::Validation("New passwords do not match.".into()));
    }
    password::validate_password_for_email(&input.new_password, &user.email).map_err(AppError::Validation)?;

    let mfa_enabled = authentication_service::account_mfa_enabled(core)?;
    if mfa_enabled {
        let code = input.totp.as_deref().unwrap_or("").trim();
        if code.is_empty() {
            return Err(AppError::Unauthorized(
                "Enter your Google Authenticator code to change the password.".into(),
            ));
        }
        crate::services::mfa_service::verify_totp(core, user_id, code, "password_change")?;
    }

    let hash = password::hash_secret(&input.new_password)?;
    let revoked = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::update_password_hash(&tx, user_id, &hash)?;
        let revoked = match current_session_id {
            Some(id) => repo::revoke_other_sessions(&tx, user_id, id)?,
            None => repo::revoke_all_sessions(&tx, user_id)?,
        };
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "password_changed",
                severity: "warning",
                description: &format!(
                    "Master password was changed. {revoked} other session(s) were revoked."
                ),
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        revoked
    };
    send_auth_notice(
        core,
        user_id,
        "password_changed",
        "Master password changed",
        "The master password for your NEXLOCK account was changed.",
        &[
            format!("Account: {}", user.email),
            format!("{revoked} other session(s) were signed out."),
            "Google Authenticator and recovery codes were not changed.".to_string(),
        ],
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// PIN
// ---------------------------------------------------------------------------

fn pin_enabled(conn: &rusqlite::Connection, user_id: i64) -> AppResult<bool> {
    Ok(repo::get_auth_method(conn, user_id, "pin")?
        .map(|m| m.enabled && m.secret_hash.is_some())
        .unwrap_or(false))
}

/// Set up or change the PIN (4-12 digits). Requires primary auth (+ TOTP when
/// MFA is enabled). Changing an existing PIN with the PIN itself is allowed.
pub fn set_pin(core: &Core, user_id: i64, input: &PinSetupInput) -> AppResult<()> {
    let method = input
        .current_method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or("password");
    let method = authentication_service::normalize_method(method)?;
    if method == "pin" && !pin_enabled(&core.db.lock(), user_id)? {
        return Err(AppError::Validation(
            "No PIN is configured yet. Confirm with your master password.".into(),
        ));
    }
    authentication_service::verify_reauth(
        core,
        user_id,
        &ReauthInput {
            method: method.to_string(),
            credential: input.current_credential.clone(),
            totp: input.totp.clone(),
        },
        true,
    )?;
    if input.new_pin != input.confirm_pin {
        return Err(AppError::Validation("PINs do not match.".into()));
    }
    pin_sec::validate_pin(&input.new_pin).map_err(AppError::Validation)?;
    let was_enabled = pin_enabled(&core.db.lock(), user_id)?;
    let hash = pin_sec::hash_pin(&input.new_pin)?;
    let email = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user = repo::get_user_by_id(&tx, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        repo::upsert_auth_method(&tx, user_id, "pin", true, Some(&hash))?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: if was_enabled { "pin_changed" } else { "pin_set" },
                severity: "info",
                description: if was_enabled {
                    "PIN was changed."
                } else {
                    "PIN unlock was set up."
                },
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        user.email
    };
    send_auth_notice(
        core,
        user_id,
        if was_enabled { "pin_changed" } else { "pin_set" },
        if was_enabled { "PIN changed" } else { "PIN set up" },
        if was_enabled {
            "The unlock PIN for your NEXLOCK account was changed."
        } else {
            "A PIN was added as an unlock method for your NEXLOCK account."
        },
        &[
            format!("Account: {email}"),
            "The PIN is stored only as a salted Argon2id hash.".to_string(),
        ],
    );
    Ok(())
}

/// Remove the PIN. Requires primary auth (+ TOTP when MFA is enabled).
pub fn remove_pin(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    if !pin_enabled(&core.db.lock(), user_id)? {
        return Err(AppError::Validation("PIN is not configured.".into()));
    }
    let method = authentication_service::normalize_method(&reauth.method)?;
    if method == "pin" {
        return Err(AppError::Validation(
            "Confirm with your master password to remove the PIN.".into(),
        ));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let email = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user = repo::get_user_by_id(&tx, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        repo::clear_pin(&tx, user_id)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "pin_removed",
                severity: "info",
                description: "PIN unlock was removed.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        user.email
    };
    send_auth_notice(
        core,
        user_id,
        "pin_removed",
        "PIN removed",
        "PIN unlock was removed from your NEXLOCK account.",
        &[format!("Account: {email}")],
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows Hello
// ---------------------------------------------------------------------------

/// Enable Windows Hello as an unlock method. Requires primary auth (+ TOTP when
/// MFA is enabled) and a successful Windows Hello verification.
pub fn enable_hello(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    if !windows_hello::is_available() {
        return Err(AppError::NotSupported(
            "Windows Hello is not set up on this computer. Set up a Windows Hello PIN, fingerprint, or face sign-in in Windows Settings first.".into(),
        ));
    }
    if !windows_hello::request_verification("Enable Windows Hello for NEXLOCK") {
        return Err(AppError::Unauthorized(
            "Windows Hello verification was cancelled or did not succeed.".into(),
        ));
    }
    let email = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let user = repo::get_user_by_id(&tx, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
        repo::upsert_auth_method(&tx, user_id, "windows_hello", true, None)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "settings_changed",
                severity: "info",
                description: "Windows Hello was enabled as an unlock method.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        user.email
    };
    send_auth_notice(
        core,
        user_id,
        "security_config_changed",
        "Windows Hello enabled",
        "Windows Hello can now be used to unlock NEXLOCK.",
        &[
            format!("Account: {email}"),
            "NEXLOCK does not store any biometric data; Windows manages the credential.".to_string(),
        ],
    );
    Ok(())
}

/// Disable Windows Hello. Requires primary auth (+ TOTP when MFA is enabled).
pub fn disable_hello(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    if !hello_enabled(&core.db.lock(), user_id)? {
        return Err(AppError::Validation("Windows Hello is not enabled in NEXLOCK.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let mut conn = core.db.lock();
    let tx = conn.transaction()?;
    repo::upsert_auth_method(&tx, user_id, "windows_hello", false, None)?;
    repo::insert_event(
        &tx,
        &repo::NewEvent {
            user_id: Some(user_id),
            event_type: "settings_changed",
            severity: "info",
            description: "Windows Hello was disabled as an unlock method.",
            app_id: None,
            metadata: None,
        },
    )?;
    tx.commit()?;
    Ok(())
}

fn hello_enabled(conn: &rusqlite::Connection, user_id: i64) -> AppResult<bool> {
    Ok(repo::get_auth_method(conn, user_id, "windows_hello")?
        .map(|m| m.enabled)
        .unwrap_or(false))
}

/// Show the Windows Hello prompt to test availability.
pub fn test_hello() -> bool {
    windows_hello::request_verification("Test Windows Hello for NEXLOCK")
}

pub fn hello_availability() -> bool {
    windows_hello::is_available()
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

pub fn get_settings(core: &Core) -> AppSettings {
    let conn = core.db.lock();
    repo::get_app_settings(&conn)
}

fn sanitize_settings(mut s: AppSettings) -> AppSettings {
    s.theme = match s.theme.as_str() {
        "light" | "dark" | "system" => s.theme,
        _ => "system".into(),
    };
    s.accent = match s.accent.as_str() {
        "blue" | "indigo" | "teal" | "violet" | "slate" => s.accent,
        _ => "blue".into(),
    };
    s.language = match s.language.as_str() {
        "en" => s.language,
        _ => "en".into(),
    };
    s.default_page = match s.default_page.as_str() {
        "dashboard" | "applications" | "protection" | "authentication" | "mfa" | "logs" | "notifications" | "settings" => {
            s.default_page
        }
        _ => "dashboard".into(),
    };
    s.session_timeout_minutes = s.session_timeout_minutes.clamp(5, 480);
    s.failed_attempt_limit = s.failed_attempt_limit.clamp(3, 20);
    s.lockout_duration_minutes = s.lockout_duration_minutes.clamp(1, 1440);
    s.email_code_expiry_minutes = s.email_code_expiry_minutes.clamp(5, 60);
    s.reset_code_expiry_minutes = s.reset_code_expiry_minutes.clamp(5, 60);
    s.resend_cooldown_seconds = s.resend_cooldown_seconds.clamp(30, 300);
    s.intruder_capture_threshold = s.intruder_capture_threshold.clamp(1, 20);
    s.intruder_retention_limit = s.intruder_retention_limit.clamp(1, 100);
    s
}

fn security_fields(s: &AppSettings) -> Vec<(&'static str, String)> {
    vec![
        ("session_timeout_minutes", s.session_timeout_minutes.to_string()),
        ("failed_attempt_limit", s.failed_attempt_limit.to_string()),
        ("lockout_duration_minutes", s.lockout_duration_minutes.to_string()),
        ("email_code_expiry_minutes", s.email_code_expiry_minutes.to_string()),
        ("reset_code_expiry_minutes", s.reset_code_expiry_minutes.to_string()),
        ("resend_cooldown_seconds", s.resend_cooldown_seconds.to_string()),
        ("require_mfa_for_unlock", s.require_mfa_for_unlock.to_string()),
        ("require_reauth_sensitive", s.require_reauth_sensitive.to_string()),
        ("require_email_for_uninstall", s.require_email_for_uninstall.to_string()),
        ("intruder_capture_enabled", s.intruder_capture_enabled.to_string()),
        ("intruder_capture_threshold", s.intruder_capture_threshold.to_string()),
        ("intruder_retention_limit", s.intruder_retention_limit.to_string()),
        ("tamper_guard_enabled", s.tamper_guard_enabled.to_string()),
    ]
}

/// Update application settings. Changes to security-related fields require
/// fresh primary re-authentication (+ TOTP when MFA is enabled). Appearance and
/// general preferences are saved without re-authentication.
pub fn update_settings(
    core: &Core,
    user_id: i64,
    new_settings: &AppSettings,
    reauth: Option<&ReauthInput>,
) -> AppResult<AppSettings> {
    let sanitized = sanitize_settings(new_settings.clone());
    let old = get_settings(core);
    let old_fields = security_fields(&old);
    let new_fields = security_fields(&sanitized);
    let changed: Vec<&'static str> = old_fields
        .iter()
        .zip(new_fields.iter())
        .filter(|((_, a), (_, b))| a != b)
        .map(|((name, _), _)| *name)
        .collect();

    if !changed.is_empty() {
        let reauth = reauth.ok_or_else(|| {
            AppError::Unauthorized("Confirm your identity to change security settings.".into())
        })?;
        authentication_service::verify_reauth(core, user_id, reauth, true)?;
    }
    if sanitized.require_mfa_for_unlock && !authentication_service::account_mfa_enabled(core)? {
        return Err(AppError::Validation(
            "Enable Google Authenticator before requiring it for app unlock.".into(),
        ));
    }
    {
        let conn = core.db.lock();
        repo::save_app_settings(&conn, &sanitized)?;
        if !changed.is_empty() {
            repo::insert_event(
                &conn,
                &repo::NewEvent {
                    user_id: Some(user_id),
                    event_type: "settings_changed",
                    severity: "info",
                    description: &format!("Security settings updated: {}.", changed.join(", ")),
                    app_id: None,
                    metadata: None,
                },
            )?;
        }
    }
    if !changed.is_empty() {
        send_auth_notice(
            core,
            user_id,
            "security_config_changed",
            "Security settings changed",
            "Security-related settings for your NEXLOCK account were changed.",
            &[format!("Changed: {}", changed.join(", "))],
        );
    }
    Ok(sanitized)
}

/// Update only the sidebar collapsed flag (cheap, non-security preference used
/// by the sidebar toggle).
pub fn set_sidebar_collapsed(core: &Core, collapsed: bool) -> AppResult<()> {
    let conn = core.db.lock();
    repo::set_bool(&conn, "sidebar_collapsed", collapsed)
}

/// Persist theme early (before sign-in) so the unlock screen respects it.
pub fn set_public_theme(core: &Core, theme: &str, accent: Option<&str>) -> AppResult<PublicSettings> {
    let theme = match theme {
        "light" | "dark" | "system" => theme,
        _ => return Err(AppError::Validation("Theme must be light, dark, or system.".into())),
    };
    let conn = core.db.lock();
    repo::set_raw(&conn, "theme", theme)?;
    if let Some(accent) = accent {
        let accent = match accent {
            "blue" | "indigo" | "teal" | "violet" | "slate" => accent,
            _ => "blue",
        };
        repo::set_raw(&conn, "accent", accent)?;
    }
    Ok(repo::public_settings(&conn))
}

#[allow(dead_code)]
fn _known(method: &str) -> bool {
    is_known_method(method)
}
