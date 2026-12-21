use rusqlite::{params, Connection, OptionalExtension};

use crate::database::models::{AppSettings, NotificationPrefs, PublicSettings};
use crate::errors::AppResult;
use crate::util::now_iso;

pub fn get_raw(conn: &Connection, key: &str) -> AppResult<Option<String>> {
    Ok(conn
        .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
        .optional()?)
}

pub fn set_raw(conn: &Connection, key: &str, value: &str) -> AppResult<()> {
    conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now_iso()],
    )?;
    Ok(())
}

pub fn delete_raw(conn: &Connection, key: &str) -> AppResult<()> {
    conn.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
    Ok(())
}

pub fn get_string(conn: &Connection, key: &str, default: &str) -> String {
    get_raw(conn, key)
        .ok()
        .flatten()
        .unwrap_or_else(|| default.to_string())
}

pub fn get_bool(conn: &Connection, key: &str, default: bool) -> bool {
    match get_raw(conn, key).ok().flatten() {
        Some(v) => matches!(v.as_str(), "true" | "1"),
        None => default,
    }
}

pub fn set_bool(conn: &Connection, key: &str, value: bool) -> AppResult<()> {
    set_raw(conn, key, if value { "true" } else { "false" })
}

pub fn get_i64(conn: &Connection, key: &str, default: i64) -> i64 {
    get_raw(conn, key)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(default)
}

pub fn set_i64(conn: &Connection, key: &str, value: i64) -> AppResult<()> {
    set_raw(conn, key, &value.to_string())
}

/// Load all non-secret application settings.
pub fn get_app_settings(conn: &Connection) -> AppSettings {
    let d = AppSettings::default();
    AppSettings {
        theme: get_string(conn, "theme", &d.theme),
        accent: get_string(conn, "accent", &d.accent),
        sidebar_collapsed: get_bool(conn, "sidebar_collapsed", d.sidebar_collapsed),
        reduce_animations: get_bool(conn, "reduce_animations", d.reduce_animations),
        language: get_string(conn, "language", &d.language),
        default_page: get_string(conn, "default_page", &d.default_page),
        start_with_windows: get_bool(conn, "start_with_windows", d.start_with_windows),
        minimize_to_tray: get_bool(conn, "minimize_to_tray", d.minimize_to_tray),
        session_timeout_minutes: get_i64(conn, "session_timeout_minutes", d.session_timeout_minutes).clamp(5, 480),
        failed_attempt_limit: get_i64(conn, "failed_attempt_limit", d.failed_attempt_limit).clamp(3, 20),
        lockout_duration_minutes: get_i64(conn, "lockout_duration_minutes", d.lockout_duration_minutes).clamp(1, 1440),
        email_code_expiry_minutes: get_i64(conn, "email_code_expiry_minutes", d.email_code_expiry_minutes).clamp(5, 60),
        reset_code_expiry_minutes: get_i64(conn, "reset_code_expiry_minutes", d.reset_code_expiry_minutes).clamp(5, 60),
        resend_cooldown_seconds: get_i64(conn, "resend_cooldown_seconds", d.resend_cooldown_seconds).clamp(30, 300),
        require_mfa_for_unlock: get_bool(conn, "require_mfa_for_unlock", d.require_mfa_for_unlock),
        require_reauth_sensitive: get_bool(conn, "require_reauth_sensitive", d.require_reauth_sensitive),
        require_email_for_uninstall: get_bool(conn, "require_email_for_uninstall", d.require_email_for_uninstall),
        intruder_capture_enabled: get_bool(conn, "intruder_capture_enabled", d.intruder_capture_enabled),
        intruder_capture_threshold: get_i64(conn, "intruder_capture_threshold", d.intruder_capture_threshold).clamp(1, 20),
        intruder_retention_limit: get_i64(conn, "intruder_retention_limit", d.intruder_retention_limit).clamp(1, 100),
        tamper_guard_enabled: get_bool(conn, "tamper_guard_enabled", d.tamper_guard_enabled),
    }
}

/// Persist every field of the settings object.
pub fn save_app_settings(conn: &Connection, s: &AppSettings) -> AppResult<()> {
    set_raw(conn, "theme", &s.theme)?;
    set_raw(conn, "accent", &s.accent)?;
    set_bool(conn, "sidebar_collapsed", s.sidebar_collapsed)?;
    set_bool(conn, "reduce_animations", s.reduce_animations)?;
    set_raw(conn, "language", &s.language)?;
    set_raw(conn, "default_page", &s.default_page)?;
    set_bool(conn, "start_with_windows", s.start_with_windows)?;
    set_bool(conn, "minimize_to_tray", s.minimize_to_tray)?;
    set_i64(conn, "session_timeout_minutes", s.session_timeout_minutes)?;
    set_i64(conn, "failed_attempt_limit", s.failed_attempt_limit)?;
    set_i64(conn, "lockout_duration_minutes", s.lockout_duration_minutes)?;
    set_i64(conn, "email_code_expiry_minutes", s.email_code_expiry_minutes)?;
    set_i64(conn, "reset_code_expiry_minutes", s.reset_code_expiry_minutes)?;
    set_i64(conn, "resend_cooldown_seconds", s.resend_cooldown_seconds)?;
    set_bool(conn, "require_mfa_for_unlock", s.require_mfa_for_unlock)?;
    set_bool(conn, "require_reauth_sensitive", s.require_reauth_sensitive)?;
    set_bool(conn, "require_email_for_uninstall", s.require_email_for_uninstall)?;
    set_bool(conn, "intruder_capture_enabled", s.intruder_capture_enabled)?;
    set_i64(conn, "intruder_capture_threshold", s.intruder_capture_threshold)?;
    set_i64(conn, "intruder_retention_limit", s.intruder_retention_limit)?;
    set_bool(conn, "tamper_guard_enabled", s.tamper_guard_enabled)?;
    super::sync::enqueue_if_enabled(
        conn,
        "account_settings",
        "local",
        "update",
        serde_json::json!({
            "theme": s.theme,
            "accent": s.accent,
            "language": s.language,
            "defaultPage": s.default_page,
            "minimizeToTray": s.minimize_to_tray,
            "sessionTimeoutMinutes": s.session_timeout_minutes,
            "failedAttemptLimit": s.failed_attempt_limit,
            "lockoutDurationMinutes": s.lockout_duration_minutes,
            "requireMfaForUnlock": s.require_mfa_for_unlock,
            "requireReauthSensitive": s.require_reauth_sensitive,
        }),
    );
    Ok(())
}

pub fn public_settings(conn: &Connection) -> PublicSettings {
    let s = get_app_settings(conn);
    PublicSettings {
        theme: s.theme,
        accent: s.accent,
        sidebar_collapsed: s.sidebar_collapsed,
        reduce_animations: s.reduce_animations,
        language: s.language,
    }
}

pub fn get_active_profile_id(conn: &Connection) -> AppResult<i64> {
    if let Some(v) = get_raw(conn, "active_profile_id")? {
        if let Ok(id) = v.parse::<i64>() {
            let exists: Option<i64> = conn
                .query_row("SELECT id FROM application_profiles WHERE id = ?1", params![id], |r| r.get(0))
                .optional()?;
            if exists.is_some() {
                return Ok(id);
            }
        }
    }
    let id: Option<i64> = conn
        .query_row(
            "SELECT id FROM application_profiles WHERE is_default = 1 ORDER BY id ASC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id.unwrap_or(1))
}

pub fn set_active_profile_id(conn: &Connection, id: i64) -> AppResult<()> {
    set_i64(conn, "active_profile_id", id)
}

pub fn is_protection_paused(conn: &Connection) -> bool {
    get_bool(conn, "protection_paused", false)
}

pub fn set_protection_paused(conn: &Connection, paused: bool) -> AppResult<()> {
    set_bool(conn, "protection_paused", paused)
}

pub fn get_notification_prefs(conn: &Connection, user_id: i64) -> AppResult<NotificationPrefs> {
    let row = conn
        .query_row(
            "SELECT auth_alerts, suspicious_activity, recovery_notifications, protection_alerts,
                    email_enabled, in_app_enabled, updated_at
             FROM notification_preferences WHERE user_id = ?1",
            params![user_id],
            |r| {
                Ok(NotificationPrefs {
                    auth_alerts: r.get::<_, i64>(0)? != 0,
                    suspicious_activity: r.get::<_, i64>(1)? != 0,
                    recovery_notifications: r.get::<_, i64>(2)? != 0,
                    protection_alerts: r.get::<_, i64>(3)? != 0,
                    email_enabled: r.get::<_, i64>(4)? != 0,
                    in_app_enabled: r.get::<_, i64>(5)? != 0,
                    updated_at: r.get(6)?,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

pub fn save_notification_prefs(conn: &Connection, user_id: i64, p: &NotificationPrefs) -> AppResult<()> {
    conn.execute(
        "INSERT INTO notification_preferences
            (user_id, auth_alerts, suspicious_activity, recovery_notifications, protection_alerts,
             email_enabled, in_app_enabled, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(user_id) DO UPDATE SET
            auth_alerts = excluded.auth_alerts,
            suspicious_activity = excluded.suspicious_activity,
            recovery_notifications = excluded.recovery_notifications,
            protection_alerts = excluded.protection_alerts,
            email_enabled = excluded.email_enabled,
            in_app_enabled = excluded.in_app_enabled,
            updated_at = excluded.updated_at",
        params![
            user_id,
            p.auth_alerts as i64,
            p.suspicious_activity as i64,
            p.recovery_notifications as i64,
            p.protection_alerts as i64,
            p.email_enabled as i64,
            p.in_app_enabled as i64,
            now_iso()
        ],
    )?;
    Ok(())
}
