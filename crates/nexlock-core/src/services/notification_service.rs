//! Notification centre (derived from security events) + email notifications.
//! Email delivery is best-effort and never blocks or breaks local security.

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::email::smtp::{send_and_record, smtp_configured};
use crate::email::templates;
use crate::errors::AppResult;
use crate::util::now_iso;
use crate::Core;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyCategory {
    Auth,
    Suspicious,
    Recovery,
    Protection,
}

impl NotifyCategory {
    fn allowed(self, prefs: &NotificationPrefs) -> bool {
        match self {
            NotifyCategory::Auth => prefs.auth_alerts,
            NotifyCategory::Suspicious => prefs.suspicious_activity,
            NotifyCategory::Recovery => prefs.recovery_notifications,
            NotifyCategory::Protection => prefs.protection_alerts,
        }
    }
}

/// Category of an event for notification preferences, or `None` when the
/// event is not shown in the notification centre.
pub fn event_category(event_type: &str) -> Option<NotifyCategory> {
    match event_type {
        "login_failed" | "auth_locked_out" | "password_changed" | "pin_set" | "pin_changed" | "pin_removed"
        | "pin_failed" | "hello_failed" | "mfa_enrolled" | "mfa_failed" | "mfa_disabled" | "mfa_replaced"
        | "session_revoked" | "email_changed" => Some(NotifyCategory::Auth),
        "suspicious_activity" | "path_verification_failed" | "intruder_captured" | "intruder_email_sent" => Some(NotifyCategory::Suspicious),
        "password_reset_completed" | "recovery_code_used" | "recovery_codes_regenerated" | "recovery_email_verified"
        | "recovery_totp_verified" | "recovery_totp_failed" => Some(NotifyCategory::Recovery),
        "app_launch_blocked" | "app_access_denied" | "protection_paused" | "protection_resumed" | "lock_all"
        | "app_unprotected" | "app_rule_changed" => Some(NotifyCategory::Protection),
        _ => None,
    }
}

pub fn event_title(event_type: &str) -> &'static str {
    match event_type {
        "account_created" => "Account created",
        "email_verification_sent" => "Verification email sent",
        "email_verified" => "Email verified",
        "email_change_requested" => "Email change requested",
        "email_changed" => "Email address changed",
        "login_success" => "Unlocked",
        "login_failed" => "Failed sign-in attempt",
        "auth_locked_out" => "Authentication locked",
        "password_changed" => "Password changed",
        "password_reset_completed" => "Password reset completed",
        "pin_set" => "PIN set up",
        "pin_changed" => "PIN changed",
        "pin_removed" => "PIN removed",
        "pin_failed" => "Failed PIN attempt",
        "hello_verified" => "Windows Hello verified",
        "hello_failed" => "Windows Hello failed",
        "mfa_enrolled" => "Google Authenticator enabled",
        "mfa_verified" => "Authenticator code verified",
        "mfa_failed" => "Failed authenticator code",
        "mfa_disabled" => "Google Authenticator disabled",
        "mfa_replaced" => "Authenticator replaced",
        "recovery_code_used" => "Recovery code used",
        "recovery_codes_regenerated" => "Recovery codes regenerated",
        "recovery_email_sent" => "Recovery email sent",
        "recovery_email_verified" => "Recovery email verified",
        "recovery_totp_verified" => "Recovery: authenticator verified",
        "recovery_totp_failed" => "Recovery: authenticator failed",
        "app_protected" => "Application protected",
        "app_unprotected" => "Application unprotected",
        "app_rule_changed" => "Protection rule changed",
        "app_launch_blocked" => "Blocked launch",
        "app_access_denied" => "Access denied",
        "app_unlocked" => "Application unlocked",
        "protection_started" => "Protection started",
        "protection_paused" => "Protection paused",
        "protection_resumed" => "Protection resumed",
        "lock_all" => "All applications locked",
        "settings_changed" => "Settings changed",
        "smtp_changed" => "Email settings changed",
        "intruder_captured" => "Intruder photo captured",
        "intruder_email_sent" => "Intruder photo emailed",
        "intruder_email_failed" => "Intruder photo email failed",
        "quit_authorized" => "Quit authorized",
        "quit_denied" => "Quit denied",
        "suspicious_activity" => "Suspicious activity",
        "path_verification_failed" => "Path verification failed",
        "session_revoked" => "Session revoked",
        "cloud_sign_in" => "Cloud account connected",
        "cloud_sign_out" => "Cloud account disconnected",
        "cloud_sync" => "Cloud sync",
        _ => "Security event",
    }
}

fn notifiable(event: &SecurityEvent, prefs: &NotificationPrefs) -> Option<NotifyCategory> {
    let cat = event_category(&event.event_type)?;
    // Warnings and critical events always reach the centre (subject to
    // preferences); info events only when they are notable account changes.
    let included = match event.severity.as_str() {
        "warning" | "critical" => true,
        _ => matches!(
            event.event_type.as_str(),
            "email_changed"
                | "password_changed"
                | "mfa_enrolled"
                | "mfa_disabled"
                | "mfa_replaced"
                | "recovery_codes_regenerated"
                | "session_revoked"
        ),
    };
    if included && cat.allowed(prefs) {
        Some(cat)
    } else {
        None
    }
}

fn last_read_id(conn: &rusqlite::Connection) -> i64 {
    repo::get_raw(conn, "notifications_last_read_event_id")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
}

/// In-app notifications, newest first.
pub fn list_in_app(core: &Core, user_id: i64, limit: i64) -> AppResult<Vec<InAppNotification>> {
    let conn = core.db.lock();
    let prefs = repo::get_notification_prefs(&conn, user_id)?;
    if !prefs.in_app_enabled {
        return Ok(Vec::new());
    }
    let read_upto = last_read_id(&conn);
    let events = repo::recent_events(&conn, 400)?;
    let mut out = Vec::new();
    for ev in events {
        if notifiable(&ev, &prefs).is_none() {
            continue;
        }
        out.push(InAppNotification {
            id: ev.id,
            event_type: ev.event_type.clone(),
            severity: ev.severity.clone(),
            title: event_title(&ev.event_type).to_string(),
            description: ev.description.clone(),
            read: ev.id <= read_upto,
            created_at: ev.created_at.clone(),
        });
        if out.len() as i64 >= limit.clamp(1, 200) {
            break;
        }
    }
    Ok(out)
}

pub fn unread_count(core: &Core, user_id: i64) -> AppResult<i64> {
    let conn = core.db.lock();
    let prefs = repo::get_notification_prefs(&conn, user_id)?;
    if !prefs.in_app_enabled {
        return Ok(0);
    }
    let read_upto = last_read_id(&conn);
    let events = repo::events_after_id(&conn, read_upto, 500)?;
    let mut count = 0i64;
    for ev in events {
        if notifiable(&ev, &prefs).is_some() {
            count += 1;
        }
    }
    Ok(count)
}

pub fn mark_all_read(core: &Core, user_id: i64) -> AppResult<()> {
    let conn = core.db.lock();
    let _ = user_id;
    let latest = repo::latest_event_id(&conn)?;
    repo::set_i64(&conn, "notifications_last_read_event_id", latest)?;
    Ok(())
}

pub fn list_email_log(core: &Core, limit: i64) -> AppResult<Vec<EmailNotificationRow>> {
    let conn = core.db.lock();
    repo::list_email_notifications(&conn, limit.clamp(1, 200))
}

/// Send a security notification email if the user enabled that category and
/// email delivery. Never returns an error; delivery is logged in
/// `email_notifications`.
pub fn send_security_email(
    core: &Core,
    user_id: i64,
    category: NotifyCategory,
    notification_type: &str,
    title: &str,
    intro: &str,
    lines: &[String],
    security_note: &str,
) {
    let (allowed, email) = {
        let conn = core.db.lock();
        let prefs = match repo::get_notification_prefs(&conn, user_id) {
            Ok(p) => p,
            Err(_) => return,
        };
        let user = match repo::get_user_by_id(&conn, user_id) {
            Ok(Some(u)) => u,
            _ => return,
        };
        (prefs.email_enabled && category.allowed(&prefs) && user.email_verified, user.email)
    };
    if !allowed || !smtp_configured(core) {
        return;
    }
    let content = templates::notification_email(title, intro, lines, security_note);
    let _ = send_and_record(
        core,
        Some(user_id),
        notification_type,
        &email,
        &content.subject,
        &content.text,
        &content.html,
    );
}

/// Mark all read + timestamp helper used by the sync layer.
pub fn notifications_last_read_key() -> &'static str {
    "notifications_last_read_event_id"
}

pub fn now_timestamp() -> String {
    now_iso()
}
