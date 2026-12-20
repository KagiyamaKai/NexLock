use rusqlite::{params, Connection};

use crate::util::{now_iso, parse_iso, seconds_since};

/// Result of evaluating the persisted failure history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutStatus {
    pub locked: bool,
    pub seconds_remaining: i64,
    pub failures: i64,
    pub attempts_remaining: u32,
}

/// Insert an authentication attempt row.
pub fn record_attempt(
    conn: &Connection,
    user_id: Option<i64>,
    identifier: &str,
    method: &str,
    success: bool,
    source: &str,
    failure_reason: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO authentication_attempts (user_id, identifier, method, success, source, failure_reason, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            user_id,
            identifier,
            method,
            if success { 1 } else { 0 },
            source,
            failure_reason,
            now_iso()
        ],
    )?;
    Ok(())
}

/// Count consecutive failures for an identifier across the given methods,
/// looking back at most `window_secs` (or unlimited when `None`). A success
/// resets the chain. Returns `(failures, last_failure_time)`.
pub fn consecutive_failures(
    conn: &Connection,
    identifier: &str,
    methods: &[&str],
    window_secs: Option<i64>,
) -> rusqlite::Result<(i64, Option<String>)> {
    if methods.is_empty() {
        return Ok((0, None));
    }
    let placeholders = (0..methods.len()).map(|i| format!("?{}", i + 2)).collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT success, created_at FROM authentication_attempts
         WHERE identifier = ?1 AND method IN ({placeholders})
         ORDER BY id DESC LIMIT 100"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut params_vec: Vec<&dyn rusqlite::ToSql> = Vec::new();
    params_vec.push(&identifier);
    for m in methods {
        params_vec.push(m);
    }
    let rows = stmt.query_map(params_vec.as_slice(), |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut failures = 0i64;
    let mut last_failure: Option<String> = None;
    for row in rows {
        let (success, created_at) = row?;
        if success != 0 {
            break;
        }
        if let Some(window) = window_secs {
            if seconds_since(&created_at) > window {
                break;
            }
        }
        if last_failure.is_none() {
            last_failure = Some(created_at.clone());
        }
        failures += 1;
    }
    Ok((failures, last_failure))
}

/// Evaluate lockout state.
///
/// * `limit`: failures required to trigger a lockout.
/// * `lockout_secs`: how long the lockout lasts after the latest failure.
/// * `window_secs`: only failures within this window count (None = all).
pub fn lockout_state(
    conn: &Connection,
    identifier: &str,
    methods: &[&str],
    limit: u32,
    lockout_secs: i64,
    window_secs: Option<i64>,
) -> rusqlite::Result<LockoutStatus> {
    let limit = limit.max(1) as i64;
    let (failures, last_failure) = consecutive_failures(conn, identifier, methods, window_secs)?;
    if failures >= limit {
        let elapsed = last_failure.as_deref().map(seconds_since).unwrap_or(i64::MAX);
        if elapsed < lockout_secs {
            return Ok(LockoutStatus {
                locked: true,
                seconds_remaining: (lockout_secs - elapsed).max(1),
                failures,
                attempts_remaining: 0,
            });
        }
        // Lockout window expired; the next attempt is allowed, but another
        // failure re-locks immediately.
        return Ok(LockoutStatus {
            locked: false,
            seconds_remaining: 0,
            failures,
            attempts_remaining: 1,
        });
    }
    Ok(LockoutStatus {
        locked: false,
        seconds_remaining: 0,
        failures,
        attempts_remaining: (limit - failures).max(0) as u32,
    })
}

/// Human-friendly lockout message.
pub fn format_lockout(seconds_remaining: i64) -> String {
    let secs = seconds_remaining.max(1);
    let mins = secs / 60;
    let rem = secs % 60;
    if mins > 0 {
        format!("Too many failed attempts. Try again in {mins}m {rem:02}s.")
    } else {
        format!("Too many failed attempts. Try again in {secs}s.")
    }
}

/// True if the given ISO timestamp is still within `window_secs` of now.
pub fn within_window(iso: &str, window_secs: i64) -> bool {
    match parse_iso(iso) {
        Some(t) => (chrono::Utc::now() - t).num_seconds() < window_secs,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Db;

    #[test]
    fn lockout_after_five_failures_and_persisted() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        let methods = ["password", "pin", "hello"];
        for i in 0..4 {
            record_attempt(&conn, None, "local", "password", false, "ui", Some("bad")).unwrap();
            let st = lockout_state(&conn, "local", &methods, 5, 300, None).unwrap();
            assert!(!st.locked);
            assert_eq!(st.attempts_remaining, 4 - i);
        }
        record_attempt(&conn, None, "local", "password", false, "ui", Some("bad")).unwrap();
        let st = lockout_state(&conn, "local", &methods, 5, 300, None).unwrap();
        assert!(st.locked);
        assert_eq!(st.attempts_remaining, 0);
        assert!(st.seconds_remaining > 290 && st.seconds_remaining <= 300);

        // Success resets the chain.
        record_attempt(&conn, None, "local", "pin", true, "ui", None).unwrap();
        let st = lockout_state(&conn, "local", &methods, 5, 300, None).unwrap();
        assert!(!st.locked);
        assert_eq!(st.failures, 0);
        assert_eq!(st.attempts_remaining, 5);
    }

    #[test]
    fn windowed_limiter_counts_only_recent_failures() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        // Insert an old failure directly (outside the 300s window).
        conn.execute(
            "INSERT INTO authentication_attempts (identifier, method, success, source, created_at)
             VALUES ('local','totp',0,'ui','2020-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        for _ in 0..4 {
            record_attempt(&conn, None, "local", "totp", false, "ui", Some("bad")).unwrap();
        }
        let st = lockout_state(&conn, "local", &["totp"], 5, 300, Some(300)).unwrap();
        assert!(!st.locked);
        assert_eq!(st.failures, 4);
        record_attempt(&conn, None, "local", "totp", false, "ui", Some("bad")).unwrap();
        let st = lockout_state(&conn, "local", &["totp"], 5, 300, Some(300)).unwrap();
        assert!(st.locked);
    }

    #[test]
    fn expired_lockout_allows_one_attempt() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        for _ in 0..5 {
            conn.execute(
                "INSERT INTO authentication_attempts (identifier, method, success, source, created_at)
                 VALUES ('local','password',0,'ui', strftime('%Y-%m-%dT%H:%M:%SZ','now','-10 minutes'))",
                [],
            )
            .unwrap();
        }
        let st = lockout_state(&conn, "local", &["password"], 5, 300, None).unwrap();
        assert!(!st.locked);
        assert_eq!(st.attempts_remaining, 1);
        // One more failure re-locks immediately.
        record_attempt(&conn, None, "local", "password", false, "ui", Some("bad")).unwrap();
        let st = lockout_state(&conn, "local", &["password"], 5, 300, None).unwrap();
        assert!(st.locked);
    }

    #[test]
    fn lockout_message_formatting() {
        assert_eq!(format_lockout(125), "Too many failed attempts. Try again in 2m 05s.");
        assert_eq!(format_lockout(42), "Too many failed attempts. Try again in 42s.");
    }
}
