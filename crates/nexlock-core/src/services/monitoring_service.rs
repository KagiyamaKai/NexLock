//! Activity log queries, export, dashboard summary and suspicious-activity
//! handling. Exports contain no secrets by construction (events never store
//! credentials, codes or tokens).

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::email::smtp::smtp_configured;
use crate::errors::{AppError, AppResult};
use crate::services::{notification_service, protection_service};
use crate::windows::windows_hello;
use crate::Core;

pub fn list_events(core: &Core, filter: &EventFilter) -> AppResult<EventPage> {
    let conn = core.db.lock();
    repo::list_events(&conn, filter)
}

pub fn event_counts(core: &Core) -> AppResult<EventCounts> {
    let conn = core.db.lock();
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM security_events", [], |r| r.get(0))?;
    let info: i64 = conn.query_row("SELECT COUNT(*) FROM security_events WHERE severity = 'info'", [], |r| r.get(0))?;
    let warning: i64 = conn.query_row("SELECT COUNT(*) FROM security_events WHERE severity = 'warning'", [], |r| r.get(0))?;
    let critical: i64 = conn.query_row("SELECT COUNT(*) FROM security_events WHERE severity = 'critical'", [], |r| r.get(0))?;
    Ok(EventCounts { total, info, warning, critical })
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Export filtered events as JSON or CSV. The filter limit is raised so the
/// export covers the whole filtered set (capped at 5000 rows).
pub fn export_events(core: &Core, filter: &EventFilter, format: &str) -> AppResult<String> {
    let mut f = filter.clone();
    f.limit = Some(5000);
    f.offset = Some(0);
    let page = list_events(core, &f)?;
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => {
            let export = serde_json::json!({
                "application": "NEXLOCK",
                "exportedAt": crate::util::now_iso(),
                "count": page.items.len(),
                "totalMatching": page.total,
                "events": page.items,
            });
            serde_json::to_string_pretty(&export).map_err(|e| AppError::Internal(e.to_string()))
        }
        "csv" => {
            let mut out = String::from("timestamp,event_type,severity,description,application,metadata\n");
            for e in &page.items {
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape(&e.created_at),
                    csv_escape(&e.event_type),
                    csv_escape(&e.severity),
                    csv_escape(&e.description),
                    csv_escape(e.app_name.as_deref().unwrap_or("")),
                    csv_escape(e.metadata.as_deref().unwrap_or("")),
                ));
            }
            Ok(out)
        }
        other => Err(AppError::Validation(format!("Unsupported export format: {other}"))),
    }
}

/// Build the Dashboard snapshot. Agent status is supplied by the caller (which
/// owns the IPC connection) so this stays a pure local read.
pub fn dashboard_summary(
    core: &Core,
    user_id: i64,
    agent_running: bool,
    agent_paused: bool,
    agent_elevated: bool,
) -> AppResult<DashboardSummary> {
    let conn = core.db.lock();
    let user = repo::get_user_by_id(&conn, user_id)?
        .ok_or_else(|| AppError::NotFound("Account not found.".into()))?;
    let active_profile_id = repo::get_active_profile_id(&conn)?;
    let profile_name = repo::get_profile(&conn, active_profile_id)?
        .map(|p| p.name)
        .unwrap_or_else(|| "Default".into());
    let apps = repo::list_protected_apps(&conn, active_profile_id)?;
    let enabled_apps = apps.iter().filter(|a| a.enabled).count() as i64;
    let total_apps = apps.len() as i64;
    let pin_enabled = repo::get_auth_method(&conn, user_id, "pin")?
        .map(|m| m.enabled && m.secret_hash.is_some())
        .unwrap_or(false);
    let hello_enabled = repo::get_auth_method(&conn, user_id, "windows_hello")?
        .map(|m| m.enabled)
        .unwrap_or(false);
    let mfa_row = repo::get_mfa(&conn, user_id)?;
    let settings = repo::get_app_settings(&conn);
    let recent_events = repo::recent_events(&conn, 5)?;
    let last_event = recent_events.first().cloned();
    let mut auth_methods = vec!["password".to_string()];
    if pin_enabled {
        auth_methods.push("pin".into());
    }
    if hello_enabled {
        auth_methods.push("hello".into());
    }
    // Release the DB lock before calling helpers that lock it themselves.
    drop(conn);
    let unread_notifications = notification_service::unread_count(core, user_id)?;
    let smtp = smtp_configured(core);
    let hello_available = windows_hello::is_available();
    let paused = agent_paused || protection_service::is_protection_paused(core);

    Ok(DashboardSummary {
        protected_count: enabled_apps,
        unprotected_count: (total_apps - enabled_apps).max(0),
        total_apps,
        enabled_apps,
        auth_methods,
        pin_enabled,
        hello_enabled,
        mfa_enabled: mfa_row.enabled,
        hello_available,
        email: user.email,
        email_verified: user.email_verified,
        last_event,
        recent_events,
        active_profile_name: profile_name,
        active_profile_id,
        agent_running,
        agent_paused: paused,
        agent_elevated,
        unread_notifications,
        mfa_required_for_unlock: mfa_row.enabled && settings.require_mfa_for_unlock,
        email_configured: smtp,
    })
}

/// Called after the configured number of consecutive failed authentications.
/// Records a suspicious-activity event and notifies the user by email (if
/// enabled). Camera capture is not available in this build; the event and the
/// notification are still produced.
pub fn handle_suspicious_activity(core: &Core, user_id: Option<i64>, description: &str) {
    {
        let conn = core.db.lock();
        let _ = repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id,
                event_type: "suspicious_activity",
                severity: "critical",
                description: description,
                app_id: None,
                metadata: Some("{\"source\":\"auth_monitor\"}"),
            },
        );
    }
    if let Some(uid) = user_id {
        notification_service::send_security_email(
            core,
            uid,
            notification_service::NotifyCategory::Suspicious,
            "suspicious_activity",
            "Suspicious sign-in activity",
            "Several consecutive failed authentication attempts were detected on your NEXLOCK account.",
            &[description.to_string(), "If this was not you, change your master password and review your activity log.".to_string()],
            "NEXLOCK will never ask for your password or codes by email.",
        );
    }
}
