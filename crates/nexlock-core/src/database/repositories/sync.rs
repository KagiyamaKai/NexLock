//! Durable local queue for cloud sync (`sync_events`) and the inbox of events
//! pulled from the cloud (`cloud_events_inbox`). Nothing here touches the
//! network; it is always safe to call while offline.

use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::database::models::{CloudInboxItem, SyncQueueRow};
use crate::errors::AppResult;
use crate::util::{now_iso, to_iso};

fn cloud_sync_enabled(conn: &Connection) -> bool {
    conn.query_row("SELECT value FROM settings WHERE key = 'cloud_enabled'", [], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
}

/// Append an event to the sync queue **only when cloud sync is enabled**.
/// Called from repository mutation functions so every relevant local change is
/// queued inside the same transaction as the change itself. Queueing never
/// fails the caller's operation: errors are swallowed so local security never
/// depends on cloud bookkeeping.
pub fn enqueue_if_enabled(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    operation: &str,
    payload: serde_json::Value,
) -> Option<String> {
    if !cloud_sync_enabled(conn) {
        return None;
    }
    enqueue(conn, entity_type, entity_id, operation, payload).ok()
}

/// Unconditionally enqueue an event (used by tests and cloud sign-in flows).
pub fn enqueue(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    operation: &str,
    payload: serde_json::Value,
) -> AppResult<String> {
    let event_id = uuid::Uuid::new_v4().to_string();
    let now = now_iso();
    conn.execute(
        "INSERT INTO sync_events (event_id, entity_type, entity_id, operation, payload, client_updated_at, status, attempts, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?6)",
        params![event_id, entity_type, entity_id, operation, payload.to_string(), now],
    )?;
    Ok(event_id)
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<SyncQueueRow> {
    Ok(SyncQueueRow {
        id: row.get(0)?,
        event_id: row.get(1)?,
        entity_type: row.get(2)?,
        entity_id: row.get(3)?,
        operation: row.get(4)?,
        payload: row.get(5)?,
        client_updated_at: row.get(6)?,
        status: row.get(7)?,
        attempts: row.get(8)?,
        next_attempt_at: row.get(9)?,
        last_attempt_at: row.get(10)?,
        last_error: row.get(11)?,
        server_sequence: row.get(12)?,
        created_at: row.get(13)?,
        synced_at: row.get(14)?,
    })
}

const QUEUE_COLS: &str = "id, event_id, entity_type, entity_id, operation, payload, client_updated_at, status, attempts, next_attempt_at, last_attempt_at, last_error, server_sequence, created_at, synced_at";

/// Pending events that are due (never attempted, or backoff elapsed), oldest first.
pub fn list_due(conn: &Connection, now: &str, limit: i64) -> AppResult<Vec<SyncQueueRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {QUEUE_COLS} FROM sync_events
         WHERE status = 'pending' AND (next_attempt_at IS NULL OR next_attempt_at <= ?1)
         ORDER BY id ASC LIMIT ?2"
    ))?;
    let rows = stmt.query_map(params![now, limit], map_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// All pending events regardless of backoff (used for counts and UI display).
pub fn list_pending(conn: &Connection, limit: i64) -> AppResult<Vec<SyncQueueRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {QUEUE_COLS} FROM sync_events WHERE status = 'pending' ORDER BY id ASC LIMIT ?1"
    ))?;
    let rows = stmt.query_map(params![limit], map_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_all(conn: &Connection, limit: i64) -> AppResult<Vec<SyncQueueRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {QUEUE_COLS} FROM sync_events ORDER BY id DESC LIMIT ?1"
    ))?;
    let rows = stmt.query_map(params![limit], map_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Earliest scheduled retry among pending events (for backoff computation).
pub fn next_due_at(conn: &Connection) -> AppResult<Option<String>> {
    Ok(conn.query_row(
        "SELECT MIN(next_attempt_at) FROM sync_events WHERE status = 'pending' AND next_attempt_at IS NOT NULL",
        [],
        |r| r.get::<_, Option<String>>(0),
    )?)
}

/// `(pending, pending_with_attempts, synced, conflicts)`.
pub fn counts(conn: &Connection) -> AppResult<(i64, i64, i64, i64)> {
    let pending: i64 = conn.query_row("SELECT COUNT(*) FROM sync_events WHERE status = 'pending'", [], |r| r.get(0))?;
    let failed: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sync_events WHERE status = 'pending' AND attempts > 0",
        [],
        |r| r.get(0),
    )?;
    let synced: i64 = conn.query_row("SELECT COUNT(*) FROM sync_events WHERE status = 'synced'", [], |r| r.get(0))?;
    let conflicts: i64 = conn.query_row("SELECT COUNT(*) FROM sync_events WHERE status = 'conflict'", [], |r| r.get(0))?;
    Ok((pending, failed, synced, conflicts))
}

/// Mark an event as synced. Only call after explicit server acknowledgement.
pub fn mark_synced(conn: &Connection, event_id: &str, server_sequence: Option<i64>) -> AppResult<bool> {
    let now = now_iso();
    let changed = conn.execute(
        "UPDATE sync_events
         SET status = 'synced', synced_at = ?1, last_attempt_at = ?1, last_error = NULL,
             server_sequence = COALESCE(?2, server_sequence), next_attempt_at = NULL
         WHERE event_id = ?3 AND status = 'pending'",
        params![now, server_sequence, event_id],
    )?;
    Ok(changed == 1)
}

/// The server reported that a newer version of the entity exists. The local
/// event is kept (never deleted) and flagged so the conflict is visible.
pub fn mark_conflict(conn: &Connection, event_id: &str, server_sequence: Option<i64>, reason: &str) -> AppResult<bool> {
    let now = now_iso();
    let changed = conn.execute(
        "UPDATE sync_events
         SET status = 'conflict', last_attempt_at = ?1, last_error = ?2,
             server_sequence = COALESCE(?3, server_sequence), next_attempt_at = NULL
         WHERE event_id = ?4 AND status = 'pending'",
        params![now, reason, server_sequence, event_id],
    )?;
    Ok(changed == 1)
}

/// Record a failed delivery attempt and schedule the next retry.
pub fn mark_attempt_failed(conn: &Connection, event_id: &str, error: &str, next_attempt_at: &str) -> AppResult<()> {
    let now = now_iso();
    conn.execute(
        "UPDATE sync_events
         SET attempts = attempts + 1, last_attempt_at = ?1, last_error = ?2, next_attempt_at = ?3
         WHERE event_id = ?4 AND status = 'pending'",
        params![now, error, next_attempt_at, event_id],
    )?;
    Ok(())
}

/// Reset the backoff timer of every pending event so the next sync is immediate
/// (used by an explicit "Sync now" action and after signing in).
pub fn clear_backoff(conn: &Connection) -> AppResult<()> {
    conn.execute(
        "UPDATE sync_events SET next_attempt_at = NULL WHERE status = 'pending'",
        [],
    )?;
    Ok(())
}

/// Queue for a fresh account: every pre-existing local security event that is
/// not yet in the queue is added when cloud sync is enabled for the first time.
pub fn backfill_security_events(conn: &Connection) -> AppResult<usize> {
    let mut stmt = conn.prepare(
        "SELECT e.id, e.event_type, e.severity, e.description, e.app_id, e.metadata, e.created_at
         FROM security_events e
         WHERE NOT EXISTS (SELECT 1 FROM sync_events s WHERE s.entity_type = 'security_event' AND s.entity_id = CAST(e.id AS TEXT))
         ORDER BY e.id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;
    let mut collected = Vec::new();
    for r in rows {
        collected.push(r?);
    }
    drop(stmt);
    let mut n = 0usize;
    for (id, event_type, severity, description, app_id, metadata, created_at) in collected {
        let payload = serde_json::json!({
            "eventType": event_type,
            "severity": severity,
            "description": description,
            "appId": app_id,
            "metadata": metadata,
            "createdAt": created_at,
        });
        let event_id = uuid::Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sync_events (event_id, entity_type, entity_id, operation, payload, client_updated_at, status, attempts, created_at)
             VALUES (?1, 'security_event', ?2, 'create', ?3, ?4, 'pending', 0, ?4)",
            params![event_id, id.to_string(), payload.to_string(), created_at],
        )?;
        n += 1;
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// cloud inbox (pulled events)
// ---------------------------------------------------------------------------

fn map_inbox(row: &Row<'_>) -> rusqlite::Result<CloudInboxItem> {
    let payload: String = row.get(4)?;
    Ok(CloudInboxItem {
        event_id: row.get(0)?,
        entity_type: row.get(1)?,
        entity_id: row.get(2)?,
        operation: row.get(3)?,
        payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
        client_updated_at: row.get(5)?,
        server_sequence: row.get(6)?,
        received_at: row.get(7)?,
    })
}

/// Insert a pulled event into the inbox. Returns true when it was new.
pub fn insert_inbox(conn: &Connection, item: &crate::database::models::CloudPullItem) -> AppResult<bool> {
    let changed = conn.execute(
        "INSERT OR IGNORE INTO cloud_events_inbox
            (event_id, entity_type, entity_id, operation, payload, client_updated_at, server_sequence, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            item.event_id,
            item.entity_type,
            item.entity_id,
            item.operation,
            item.payload.to_string(),
            item.client_updated_at,
            item.server_sequence,
            now_iso()
        ],
    )?;
    Ok(changed == 1)
}

pub fn list_inbox(conn: &Connection, limit: i64) -> AppResult<Vec<CloudInboxItem>> {
    let mut stmt = conn.prepare(
        "SELECT event_id, entity_type, entity_id, operation, payload, client_updated_at, server_sequence, received_at
         FROM cloud_events_inbox ORDER BY server_sequence DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], map_inbox)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn inbox_count(conn: &Connection) -> AppResult<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM cloud_events_inbox", [], |r| r.get(0))?)
}

/// Format helper so callers can schedule retries consistently.
pub fn retry_at(seconds_from_now: i64) -> String {
    to_iso(chrono::Utc::now() + chrono::Duration::seconds(seconds_from_now.max(0)))
}
