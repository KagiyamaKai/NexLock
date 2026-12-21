use rusqlite::{params, Connection, Row};

use crate::database::models::*;
use crate::errors::AppResult;
use crate::util::now_iso;

pub const EVENT_TYPES: &[&str] = &[
    "account_created",
    "email_verification_sent",
    "email_verified",
    "email_change_requested",
    "email_changed",
    "login_success",
    "login_failed",
    "auth_locked_out",
    "auth_lockout_reset",
    "password_changed",
    "password_reset_completed",
    "pin_set",
    "pin_changed",
    "pin_removed",
    "pin_failed",
    "hello_verified",
    "hello_failed",
    "mfa_enrolled",
    "mfa_verified",
    "mfa_failed",
    "mfa_disabled",
    "mfa_replaced",
    "recovery_code_used",
    "recovery_codes_regenerated",
    "recovery_email_sent",
    "recovery_email_verified",
    "recovery_totp_verified",
    "recovery_totp_failed",
    "app_protected",
    "app_unprotected",
    "app_rule_changed",
    "app_launch_blocked",
    "app_access_denied",
    "app_unlocked",
    "protection_started",
    "protection_paused",
    "protection_resumed",
    "lock_all",
    "settings_changed",
    "smtp_changed",
    "suspicious_activity",
    "path_verification_failed",
    "session_revoked",
    "cloud_sign_in",
    "cloud_sign_out",
    "cloud_sync",
    "uninstall_authorized",
    "uninstall_denied",
];

pub const SEVERITIES: &[&str] = &["info", "warning", "critical"];

pub struct NewEvent<'a> {
    pub user_id: Option<i64>,
    pub event_type: &'a str,
    pub severity: &'a str,
    pub description: &'a str,
    pub app_id: Option<i64>,
    pub metadata: Option<&'a str>,
}

/// Insert a security event. `event_type` and `severity` are validated against
/// allow-lists so callers can never inject arbitrary values.
pub fn insert_event(conn: &Connection, ev: &NewEvent<'_>) -> AppResult<i64> {
    let event_type = if EVENT_TYPES.contains(&ev.event_type) {
        ev.event_type
    } else {
        "settings_changed"
    };
    let severity = if SEVERITIES.contains(&ev.severity) {
        ev.severity
    } else {
        "info"
    };
    let now = now_iso();
    conn.execute(
        "INSERT INTO security_events (user_id, event_type, severity, description, app_id, metadata, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            ev.user_id,
            event_type,
            severity,
            ev.description,
            ev.app_id,
            ev.metadata,
            now
        ],
    )?;
    let id = conn.last_insert_rowid();
    // Queue the event for optional cloud sync (no-op unless sync is enabled).
    // Payloads never contain secrets: security events are secret-free by design.
    super::sync::enqueue_if_enabled(
        conn,
        "security_event",
        &id.to_string(),
        "create",
        serde_json::json!({
            "eventType": event_type,
            "severity": severity,
            "description": ev.description,
            "appId": ev.app_id,
            "metadata": ev.metadata,
            "createdAt": now,
        }),
    );
    Ok(id)
}

fn map_event(row: &Row<'_>) -> rusqlite::Result<SecurityEvent> {
    Ok(SecurityEvent {
        id: row.get(0)?,
        user_id: row.get(1)?,
        event_type: row.get(2)?,
        severity: row.get(3)?,
        description: row.get(4)?,
        app_id: row.get(5)?,
        app_name: row.get(6)?,
        metadata: row.get(7)?,
        created_at: row.get(8)?,
    })
}

const EVENT_SELECT: &str = "SELECT e.id, e.user_id, e.event_type, e.severity, e.description, e.app_id,
        a.name AS app_name, e.metadata, e.created_at
 FROM security_events e LEFT JOIN protected_applications a ON a.id = e.app_id";

pub fn list_events(conn: &Connection, filter: &EventFilter) -> AppResult<EventPage> {
    let mut where_clauses: Vec<String> = Vec::new();
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

    if let Some(search) = filter.search.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let like = format!("%{}%", search.replace('%', "\\%").replace('_', "\\_"));
        where_clauses.push(
            "(e.description LIKE ? ESCAPE '\\' OR e.event_type LIKE ? ESCAPE '\\' OR COALESCE(a.name,'') LIKE ? ESCAPE '\\')".into(),
        );
        args.push(Box::new(like.clone()));
        args.push(Box::new(like.clone()));
        args.push(Box::new(like));
    }
    if let Some(types) = filter.event_types.as_ref().filter(|t| !t.is_empty()) {
        let placeholders = vec!["?"; types.len()].join(",");
        where_clauses.push(format!("e.event_type IN ({placeholders})"));
        for t in types {
            args.push(Box::new(t.clone()));
        }
    }
    if let Some(sev) = filter.severity.as_ref().filter(|s| !s.is_empty() && s.as_str() != "all") {
        where_clauses.push("e.severity = ?".into());
        args.push(Box::new(sev.clone()));
    }
    if let Some(from) = filter.from.as_ref().filter(|s| !s.is_empty()) {
        where_clauses.push("e.created_at >= ?".into());
        args.push(Box::new(from.clone()));
    }
    if let Some(to) = filter.to.as_ref().filter(|s| !s.is_empty()) {
        // Accept either a full timestamp or a date (inclusive through end of day).
        let to_value = if to.len() == 10 { format!("{to}T23:59:59Z") } else { to.clone() };
        where_clauses.push("e.created_at <= ?".into());
        args.push(Box::new(to_value));
    }
    let where_sql = if where_clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_clauses.join(" AND "))
    };
    let limit = filter.limit.unwrap_or(50).clamp(1, 500);
    let offset = filter.offset.unwrap_or(0).max(0);

    let count_sql = format!(
        "SELECT COUNT(*) FROM security_events e LEFT JOIN protected_applications a ON a.id = e.app_id{where_sql}"
    );
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(args.iter().map(|b| b.as_ref())),
        |r| r.get(0),
    )?;

    let list_sql = format!("{EVENT_SELECT}{where_sql} ORDER BY e.id DESC LIMIT {limit} OFFSET {offset}");
    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(args.iter().map(|b| b.as_ref())),
        map_event,
    )?;
    let mut items = Vec::new();
    for r in rows {
        items.push(r?);
    }
    Ok(EventPage {
        items,
        total,
        limit,
        offset,
    })
}

pub fn recent_events(conn: &Connection, limit: i64) -> AppResult<Vec<SecurityEvent>> {
    let mut stmt = conn.prepare(&format!("{EVENT_SELECT} ORDER BY e.id DESC LIMIT ?1"))?;
    let rows = stmt.query_map(params![limit], map_event)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn events_by_types(conn: &Connection, types: &[&str], limit: i64) -> AppResult<Vec<SecurityEvent>> {
    if types.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = (0..types.len()).map(|i| format!("?{}", i + 1)).collect::<Vec<_>>().join(",");
    let sql = format!("{EVENT_SELECT} WHERE e.event_type IN ({placeholders}) ORDER BY e.id DESC LIMIT ?{}", types.len() + 1);
    let mut stmt = conn.prepare(&sql)?;
    let mut args: Vec<&dyn rusqlite::ToSql> = Vec::new();
    for t in types {
        args.push(t);
    }
    args.push(&limit);
    let rows = stmt.query_map(args.as_slice(), map_event)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Events with id greater than `after_id`, ascending (for notifications / cloud sync).
pub fn events_after_id(conn: &Connection, after_id: i64, limit: i64) -> AppResult<Vec<SecurityEvent>> {
    let mut stmt = conn.prepare(&format!(
        "{EVENT_SELECT} WHERE e.id > ?1 ORDER BY e.id ASC LIMIT ?2"
    ))?;
    let rows = stmt.query_map(params![after_id, limit], map_event)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_event(conn: &Connection, id: i64) -> AppResult<Option<SecurityEvent>> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(&format!("{EVENT_SELECT} WHERE e.id = ?1"), params![id], map_event)
        .optional()?)
}

pub fn latest_event_id(conn: &Connection) -> AppResult<i64> {
    Ok(conn.query_row("SELECT COALESCE(MAX(id), 0) FROM security_events", [], |r| r.get(0))?)
}

// ---------------------------------------------------------------------------
// email_notifications (delivery log)
// ---------------------------------------------------------------------------

fn map_email_notification(row: &Row<'_>) -> rusqlite::Result<EmailNotificationRow> {
    Ok(EmailNotificationRow {
        id: row.get(0)?,
        notification_type: row.get(1)?,
        recipient_email: row.get(2)?,
        subject: row.get(3)?,
        delivery_status: row.get(4)?,
        error: row.get(5)?,
        created_at: row.get(6)?,
        delivered_at: row.get(7)?,
    })
}

pub fn insert_email_notification(
    conn: &Connection,
    user_id: Option<i64>,
    notification_type: &str,
    recipient_email: &str,
    subject: &str,
) -> AppResult<i64> {
    conn.execute(
        "INSERT INTO email_notifications (user_id, notification_type, recipient_email, subject, delivery_status, created_at)
         VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
        params![user_id, notification_type, recipient_email, subject, now_iso()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn finish_email_notification(conn: &Connection, id: i64, sent: bool, error: Option<&str>) -> AppResult<()> {
    if sent {
        let now = now_iso();
        conn.execute(
            "UPDATE email_notifications SET delivery_status = 'sent', error = NULL, delivered_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
    } else {
        conn.execute(
            "UPDATE email_notifications SET delivery_status = 'failed', error = ?1 WHERE id = ?2",
            params![error, id],
        )?;
    }
    Ok(())
}

pub fn list_email_notifications(conn: &Connection, limit: i64) -> AppResult<Vec<EmailNotificationRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, notification_type, recipient_email, subject, delivery_status, error, created_at, delivered_at
         FROM email_notifications ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], map_email_notification)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}
