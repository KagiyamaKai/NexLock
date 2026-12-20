use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::database::models::*;
use crate::errors::AppResult;
use crate::util::now_iso;

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

fn map_user(row: &Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        email: row.get(1)?,
        email_verified: row.get::<_, i64>(2)? != 0,
        email_verified_at: row.get(3)?,
        password_hash: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

const USER_COLS: &str = "id, email, email_verified, email_verified_at, password_hash, created_at, updated_at";

pub fn count_users(conn: &Connection) -> AppResult<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
}

/// The single local account, if one exists.
pub fn get_user(conn: &Connection) -> AppResult<Option<User>> {
    Ok(conn
        .query_row(
            &format!("SELECT {USER_COLS} FROM users ORDER BY id ASC LIMIT 1"),
            [],
            map_user,
        )
        .optional()?)
}

pub fn get_user_by_id(conn: &Connection, id: i64) -> AppResult<Option<User>> {
    Ok(conn
        .query_row(
            &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
            params![id],
            map_user,
        )
        .optional()?)
}

pub fn get_user_by_email(conn: &Connection, email: &str) -> AppResult<Option<User>> {
    Ok(conn
        .query_row(
            &format!("SELECT {USER_COLS} FROM users WHERE email = ?1 COLLATE NOCASE"),
            params![email.trim().to_lowercase()],
            map_user,
        )
        .optional()?)
}

/// Create the local account together with its default method, MFA and
/// notification rows. Callers wrap this in a transaction.
pub fn insert_user(conn: &Connection, email: &str, password_hash: &str) -> AppResult<i64> {
    let now = now_iso();
    conn.execute(
        "INSERT INTO users (email, email_verified, password_hash, created_at, updated_at)
         VALUES (?1, 0, ?2, ?3, ?3)",
        params![email.trim().to_lowercase(), password_hash, now],
    )?;
    let user_id = conn.last_insert_rowid();
    for (method, enabled) in [("password", 1), ("pin", 0), ("windows_hello", 0)] {
        conn.execute(
            "INSERT INTO authentication_methods (user_id, method, enabled, configured_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                user_id,
                method,
                enabled,
                if enabled == 1 { Some(now.as_str()) } else { None },
                now
            ],
        )?;
    }
    conn.execute(
        "INSERT INTO mfa_configuration (user_id, enabled) VALUES (?1, 0)",
        params![user_id],
    )?;
    conn.execute(
        "INSERT INTO notification_preferences (user_id, updated_at) VALUES (?1, ?2)",
        params![user_id, now],
    )?;
    Ok(user_id)
}

pub fn update_password_hash(conn: &Connection, user_id: i64, hash: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
        params![hash, now_iso(), user_id],
    )?;
    Ok(())
}

pub fn set_email_verified(conn: &Connection, user_id: i64, email: &str) -> AppResult<()> {
    let now = now_iso();
    conn.execute(
        "UPDATE users SET email = ?1, email_verified = 1, email_verified_at = ?2, updated_at = ?2 WHERE id = ?3",
        params![email.trim().to_lowercase(), now, user_id],
    )?;
    Ok(())
}

/// Replace the registered address (already verified through the change flow).
pub fn update_verified_email(conn: &Connection, user_id: i64, new_email: &str) -> AppResult<()> {
    let now = now_iso();
    conn.execute(
        "UPDATE users SET email = ?1, email_verified = 1, email_verified_at = ?2, updated_at = ?2 WHERE id = ?3",
        params![new_email.trim().to_lowercase(), now, user_id],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// authentication_methods
// ---------------------------------------------------------------------------

fn map_auth_method(row: &Row<'_>) -> rusqlite::Result<AuthMethodRow> {
    Ok(AuthMethodRow {
        method: row.get(0)?,
        enabled: row.get::<_, i64>(1)? != 0,
        secret_hash: row.get(2)?,
        configured_at: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

pub fn get_auth_method(conn: &Connection, user_id: i64, method: &str) -> AppResult<Option<AuthMethodRow>> {
    Ok(conn
        .query_row(
            "SELECT method, enabled, secret_hash, configured_at, updated_at
             FROM authentication_methods WHERE user_id = ?1 AND method = ?2",
            params![user_id, method],
            map_auth_method,
        )
        .optional()?)
}

pub fn list_auth_methods(conn: &Connection, user_id: i64) -> AppResult<Vec<AuthMethodRow>> {
    let mut stmt = conn.prepare(
        "SELECT method, enabled, secret_hash, configured_at, updated_at
         FROM authentication_methods WHERE user_id = ?1 ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![user_id], map_auth_method)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Enable/disable an authentication method. `secret_hash` is stored when
/// provided (PIN); for password/hello it stays NULL.
pub fn upsert_auth_method(
    conn: &Connection,
    user_id: i64,
    method: &str,
    enabled: bool,
    secret_hash: Option<&str>,
) -> AppResult<()> {
    let now = now_iso();
    let configured_at = if enabled { Some(now.as_str()) } else { None };
    conn.execute(
        "INSERT INTO authentication_methods (user_id, method, enabled, secret_hash, configured_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(user_id, method) DO UPDATE SET
            enabled = excluded.enabled,
            secret_hash = COALESCE(excluded.secret_hash, authentication_methods.secret_hash),
            configured_at = CASE WHEN excluded.enabled = 1 THEN excluded.configured_at ELSE authentication_methods.configured_at END,
            updated_at = excluded.updated_at",
        params![user_id, method, enabled as i64, secret_hash, configured_at, now],
    )?;
    if !enabled && secret_hash.is_none() && method != "pin" {
        // hello/password keep no secret material
    }
    Ok(())
}

/// Remove the PIN hash entirely when the PIN is disabled.
pub fn clear_pin(conn: &Connection, user_id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE authentication_methods SET enabled = 0, secret_hash = NULL, updated_at = ?1
         WHERE user_id = ?2 AND method = 'pin'",
        params![now_iso(), user_id],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// mfa_configuration
// ---------------------------------------------------------------------------

pub fn get_mfa(conn: &Connection, user_id: i64) -> AppResult<MfaRow> {
    let row = conn
        .query_row(
            "SELECT enabled, encrypted_totp_secret, enrolled_at, last_accepted_counter, last_verified_at
             FROM mfa_configuration WHERE user_id = ?1",
            params![user_id],
            |r| {
                Ok(MfaRow {
                    enabled: r.get::<_, i64>(0)? != 0,
                    encrypted_totp_secret: r.get(1)?,
                    enrolled_at: r.get(2)?,
                    last_accepted_counter: r.get(3)?,
                    last_verified_at: r.get(4)?,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

/// Persist a freshly confirmed TOTP secret and mark MFA enabled.
pub fn enable_mfa(
    conn: &Connection,
    user_id: i64,
    encrypted_secret: &[u8],
    accepted_counter: i64,
) -> AppResult<()> {
    let now = now_iso();
    conn.execute(
        "INSERT INTO mfa_configuration (user_id, encrypted_totp_secret, enabled, enrolled_at, last_accepted_counter, last_verified_at)
         VALUES (?1, ?2, 1, ?3, ?4, ?3)
         ON CONFLICT(user_id) DO UPDATE SET
            encrypted_totp_secret = excluded.encrypted_totp_secret,
            enabled = 1,
            enrolled_at = COALESCE(mfa_configuration.enrolled_at, excluded.enrolled_at),
            last_accepted_counter = excluded.last_accepted_counter,
            last_verified_at = excluded.last_verified_at",
        params![user_id, encrypted_secret, now, accepted_counter],
    )?;
    Ok(())
}

/// Atomically advance the replay-protection counter. Returns false when a
/// newer (or equal) counter was already accepted.
pub fn advance_mfa_counter(conn: &Connection, user_id: i64, counter: i64) -> AppResult<bool> {
    let changed = conn.execute(
        "UPDATE mfa_configuration
         SET last_accepted_counter = ?1, last_verified_at = ?2
         WHERE user_id = ?3 AND (last_accepted_counter IS NULL OR last_accepted_counter < ?1)",
        params![counter, now_iso(), user_id],
    )?;
    Ok(changed == 1)
}

pub fn clear_mfa(conn: &Connection, user_id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE mfa_configuration
         SET encrypted_totp_secret = NULL, enabled = 0, enrolled_at = NULL,
             last_accepted_counter = NULL, last_verified_at = NULL
         WHERE user_id = ?1",
        params![user_id],
    )?;
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?1", params![user_id])?;
    Ok(())
}

// ---------------------------------------------------------------------------
// recovery_codes
// ---------------------------------------------------------------------------

/// Replace all recovery codes for a user (hashes + salts). Caller wraps in a transaction.
pub fn replace_recovery_codes(conn: &Connection, user_id: i64, codes: &[(String, String)]) -> AppResult<()> {
    let now = now_iso();
    conn.execute("DELETE FROM recovery_codes WHERE user_id = ?1", params![user_id])?;
    for (hash, salt) in codes {
        conn.execute(
            "INSERT INTO recovery_codes (user_id, code_hash, salt, used_at, created_at)
             VALUES (?1, ?2, ?3, NULL, ?4)",
            params![user_id, hash, salt, now],
        )?;
    }
    Ok(())
}

/// Unused codes as `(id, code_hash, salt)`.
pub fn list_unused_recovery_codes(conn: &Connection, user_id: i64) -> AppResult<Vec<(i64, String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT id, code_hash, salt FROM recovery_codes
         WHERE user_id = ?1 AND used_at IS NULL ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Consume a code atomically. Returns true only if this call marked it used.
pub fn mark_recovery_code_used(conn: &Connection, id: i64) -> AppResult<bool> {
    let changed = conn.execute(
        "UPDATE recovery_codes SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
        params![now_iso(), id],
    )?;
    Ok(changed == 1)
}

/// `(remaining, total)`.
pub fn count_recovery_codes(conn: &Connection, user_id: i64) -> AppResult<(i64, i64)> {
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    let remaining: i64 = conn.query_row(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1 AND used_at IS NULL",
        params![user_id],
        |r| r.get(0),
    )?;
    Ok((remaining, total))
}

/// Distinct generation batches (newest first).
pub fn recovery_code_batches(conn: &Connection, user_id: i64) -> AppResult<Vec<RecoveryCodeHistoryItem>> {
    let mut stmt = conn.prepare(
        "SELECT created_at, COUNT(*) AS total,
                SUM(CASE WHEN used_at IS NULL THEN 1 ELSE 0 END) AS remaining
         FROM recovery_codes WHERE user_id = ?1
         GROUP BY created_at ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map(params![user_id], |r| {
        Ok(RecoveryCodeHistoryItem {
            created_at: r.get(0)?,
            total: r.get(1)?,
            remaining: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// active_sessions
// ---------------------------------------------------------------------------

fn map_session(row: &Row<'_>) -> rusqlite::Result<SessionRow> {
    Ok(SessionRow {
        id: row.get(0)?,
        device_label: row.get(1)?,
        created_at: row.get(2)?,
        last_seen_at: row.get(3)?,
        expires_at: row.get(4)?,
        revoked_at: row.get(5)?,
        current: false,
        active: false,
    })
}

pub fn create_session(
    conn: &Connection,
    user_id: i64,
    token_hash: &str,
    device_label: &str,
    expires_at: &str,
) -> AppResult<i64> {
    let now = now_iso();
    conn.execute(
        "INSERT INTO active_sessions (user_id, token_hash, device_label, created_at, last_seen_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
        params![user_id, token_hash, device_label, now, expires_at],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_session_user(conn: &Connection, token_hash: &str) -> AppResult<Option<(SessionRow, User)>> {
    let session = conn
        .query_row(
            "SELECT id, device_label, created_at, last_seen_at, expires_at, revoked_at
             FROM active_sessions WHERE token_hash = ?1",
            params![token_hash],
            map_session,
        )
        .optional()?;
    let Some(session) = session else { return Ok(None) };
    let user_id: i64 = conn.query_row(
        "SELECT user_id FROM active_sessions WHERE id = ?1",
        params![session.id],
        |r| r.get(0),
    )?;
    let user = get_user_by_id(conn, user_id)?;
    Ok(user.map(|u| (session, u)))
}

pub fn touch_session(conn: &Connection, session_id: i64, expires_at: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE active_sessions SET last_seen_at = ?1, expires_at = ?2 WHERE id = ?3",
        params![now_iso(), expires_at, session_id],
    )?;
    Ok(())
}

pub fn revoke_session_by_id(conn: &Connection, user_id: i64, session_id: i64) -> AppResult<bool> {
    let changed = conn.execute(
        "UPDATE active_sessions SET revoked_at = ?1
         WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
        params![now_iso(), session_id, user_id],
    )?;
    Ok(changed == 1)
}

pub fn revoke_session_by_hash(conn: &Connection, token_hash: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE active_sessions SET revoked_at = ?1 WHERE token_hash = ?2 AND revoked_at IS NULL",
        params![now_iso(), token_hash],
    )?;
    Ok(())
}

/// Revoke every active session of the user. Returns how many were revoked.
pub fn revoke_all_sessions(conn: &Connection, user_id: i64) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE active_sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
        params![now_iso(), user_id],
    )?;
    Ok(changed)
}

/// Revoke every active session except the one with `keep_session_id`.
pub fn revoke_other_sessions(conn: &Connection, user_id: i64, keep_session_id: i64) -> AppResult<usize> {
    let changed = conn.execute(
        "UPDATE active_sessions SET revoked_at = ?1
         WHERE user_id = ?2 AND revoked_at IS NULL AND id <> ?3",
        params![now_iso(), user_id, keep_session_id],
    )?;
    Ok(changed)
}

pub fn list_sessions(conn: &Connection, user_id: i64, current_session_id: Option<i64>) -> AppResult<Vec<SessionRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, device_label, created_at, last_seen_at, expires_at, revoked_at
         FROM active_sessions WHERE user_id = ?1 ORDER BY created_at DESC LIMIT 50",
    )?;
    let rows = stmt.query_map(params![user_id], map_session)?;
    let now = now_iso();
    let mut out = Vec::new();
    for r in rows {
        let mut s = r?;
        s.current = Some(s.id) == current_session_id;
        s.active = s.revoked_at.is_none() && s.expires_at > now;
        out.push(s);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// email_verification_tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct EmailTokenRow {
    pub id: i64,
    pub user_id: i64,
    pub token_hash: String,
    pub code_hash: String,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub attempts: i64,
    pub created_at: String,
}

fn map_email_token(row: &Row<'_>) -> rusqlite::Result<EmailTokenRow> {
    Ok(EmailTokenRow {
        id: row.get(0)?,
        user_id: row.get(1)?,
        token_hash: row.get(2)?,
        code_hash: row.get(3)?,
        expires_at: row.get(4)?,
        used_at: row.get(5)?,
        attempts: row.get(6)?,
        created_at: row.get(7)?,
    })
}

const EMAIL_TOKEN_COLS: &str = "id, user_id, token_hash, code_hash, expires_at, used_at, attempts, created_at";

/// Insert a new verification token, invalidating any previous unused ones.
pub fn insert_email_token(
    conn: &Connection,
    user_id: i64,
    token_hash: &str,
    code_hash: &str,
    expires_at: &str,
) -> AppResult<i64> {
    let now = now_iso();
    conn.execute(
        "UPDATE email_verification_tokens SET used_at = ?1 WHERE user_id = ?2 AND used_at IS NULL",
        params![now, user_id],
    )?;
    conn.execute(
        "INSERT INTO email_verification_tokens (user_id, token_hash, code_hash, expires_at, attempts, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)",
        params![user_id, token_hash, code_hash, expires_at, now],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn latest_email_token(conn: &Connection, user_id: i64) -> AppResult<Option<EmailTokenRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {EMAIL_TOKEN_COLS} FROM email_verification_tokens
                 WHERE user_id = ?1 AND used_at IS NULL ORDER BY id DESC LIMIT 1"
            ),
            params![user_id],
            map_email_token,
        )
        .optional()?)
}

pub fn get_email_token_by_hash(conn: &Connection, token_hash: &str) -> AppResult<Option<EmailTokenRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {EMAIL_TOKEN_COLS} FROM email_verification_tokens
                 WHERE token_hash = ?1 AND used_at IS NULL ORDER BY id DESC LIMIT 1"
            ),
            params![token_hash],
            map_email_token,
        )
        .optional()?)
}

pub fn increment_email_token_attempts(conn: &Connection, id: i64) -> AppResult<i64> {
    conn.execute(
        "UPDATE email_verification_tokens SET attempts = attempts + 1 WHERE id = ?1",
        params![id],
    )?;
    Ok(conn.query_row(
        "SELECT attempts FROM email_verification_tokens WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )?)
}

pub fn mark_email_token_used(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE email_verification_tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
        params![now_iso(), id],
    )?;
    Ok(())
}

pub fn delete_email_token(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute("DELETE FROM email_verification_tokens WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn delete_email_change(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute("DELETE FROM email_change_requests WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn last_email_token_created_at(conn: &Connection, user_id: i64) -> AppResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT created_at FROM email_verification_tokens WHERE user_id = ?1 ORDER BY id DESC LIMIT 1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?)
}

// ---------------------------------------------------------------------------
// email_change_requests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct EmailChangeRow {
    pub id: i64,
    pub user_id: i64,
    pub new_email: String,
    pub verification_token_hash: String,
    pub code_hash: String,
    pub expires_at: String,
    pub verified_at: Option<String>,
    pub attempts: i64,
    pub created_at: String,
}

fn map_email_change(row: &Row<'_>) -> rusqlite::Result<EmailChangeRow> {
    Ok(EmailChangeRow {
        id: row.get(0)?,
        user_id: row.get(1)?,
        new_email: row.get(2)?,
        verification_token_hash: row.get(3)?,
        code_hash: row.get(4)?,
        expires_at: row.get(5)?,
        verified_at: row.get(6)?,
        attempts: row.get(7)?,
        created_at: row.get(8)?,
    })
}

const EMAIL_CHANGE_COLS: &str =
    "id, user_id, new_email, verification_token_hash, code_hash, expires_at, verified_at, attempts, created_at";

pub fn insert_email_change(
    conn: &Connection,
    user_id: i64,
    new_email: &str,
    token_hash: &str,
    code_hash: &str,
    expires_at: &str,
) -> AppResult<i64> {
    // Supersede earlier pending requests for this user.
    conn.execute(
        "DELETE FROM email_change_requests WHERE user_id = ?1 AND verified_at IS NULL",
        params![user_id],
    )?;
    conn.execute(
        "INSERT INTO email_change_requests (user_id, new_email, verification_token_hash, code_hash, expires_at, attempts, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
        params![user_id, new_email.trim().to_lowercase(), token_hash, code_hash, expires_at, now_iso()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn last_email_change_created_at(conn: &Connection, user_id: i64) -> AppResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT created_at FROM email_change_requests WHERE user_id = ?1 ORDER BY id DESC LIMIT 1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn latest_email_change(conn: &Connection, user_id: i64) -> AppResult<Option<EmailChangeRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {EMAIL_CHANGE_COLS} FROM email_change_requests
                 WHERE user_id = ?1 AND verified_at IS NULL ORDER BY id DESC LIMIT 1"
            ),
            params![user_id],
            map_email_change,
        )
        .optional()?)
}

pub fn get_email_change_by_hash(conn: &Connection, token_hash: &str) -> AppResult<Option<EmailChangeRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {EMAIL_CHANGE_COLS} FROM email_change_requests
                 WHERE verification_token_hash = ?1 AND verified_at IS NULL ORDER BY id DESC LIMIT 1"
            ),
            params![token_hash],
            map_email_change,
        )
        .optional()?)
}

pub fn increment_email_change_attempts(conn: &Connection, id: i64) -> AppResult<i64> {
    conn.execute(
        "UPDATE email_change_requests SET attempts = attempts + 1 WHERE id = ?1",
        params![id],
    )?;
    Ok(conn.query_row(
        "SELECT attempts FROM email_change_requests WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )?)
}

pub fn mark_email_change_verified(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE email_change_requests SET verified_at = ?1 WHERE id = ?2 AND verified_at IS NULL",
        params![now_iso(), id],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// password_reset_tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ResetTokenRow {
    pub id: i64,
    pub user_id: i64,
    pub token_hash: String,
    pub code_hash: String,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub attempts: i64,
    pub created_at: String,
    pub email_verified_at: Option<String>,
    pub mfa_verified_at: Option<String>,
}

fn map_reset_token(row: &Row<'_>) -> rusqlite::Result<ResetTokenRow> {
    Ok(ResetTokenRow {
        id: row.get(0)?,
        user_id: row.get(1)?,
        token_hash: row.get(2)?,
        code_hash: row.get(3)?,
        expires_at: row.get(4)?,
        used_at: row.get(5)?,
        attempts: row.get(6)?,
        created_at: row.get(7)?,
        email_verified_at: row.get(8)?,
        mfa_verified_at: row.get(9)?,
    })
}

const RESET_TOKEN_COLS: &str =
    "id, user_id, token_hash, code_hash, expires_at, used_at, attempts, created_at, email_verified_at, mfa_verified_at";

/// Insert a new reset token, invalidating previous unused ones.
pub fn insert_reset_token(
    conn: &Connection,
    user_id: i64,
    token_hash: &str,
    code_hash: &str,
    expires_at: &str,
) -> AppResult<i64> {
    let now = now_iso();
    conn.execute(
        "UPDATE password_reset_tokens SET used_at = ?1 WHERE user_id = ?2 AND used_at IS NULL",
        params![now, user_id],
    )?;
    conn.execute(
        "INSERT INTO password_reset_tokens (user_id, token_hash, code_hash, expires_at, attempts, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)",
        params![user_id, token_hash, code_hash, expires_at, now],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_reset_token_by_hash(conn: &Connection, token_hash: &str) -> AppResult<Option<ResetTokenRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {RESET_TOKEN_COLS} FROM password_reset_tokens
                 WHERE token_hash = ?1 ORDER BY id DESC LIMIT 1"
            ),
            params![token_hash],
            map_reset_token,
        )
        .optional()?)
}

pub fn increment_reset_attempts(conn: &Connection, id: i64) -> AppResult<i64> {
    conn.execute(
        "UPDATE password_reset_tokens SET attempts = attempts + 1 WHERE id = ?1",
        params![id],
    )?;
    Ok(conn.query_row(
        "SELECT attempts FROM password_reset_tokens WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )?)
}

pub fn set_reset_email_verified(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE password_reset_tokens SET email_verified_at = ?1 WHERE id = ?2 AND used_at IS NULL",
        params![now_iso(), id],
    )?;
    Ok(())
}

pub fn set_reset_mfa_verified(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE password_reset_tokens SET mfa_verified_at = ?1 WHERE id = ?2 AND used_at IS NULL",
        params![now_iso(), id],
    )?;
    Ok(())
}

pub fn mark_reset_used(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute(
        "UPDATE password_reset_tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
        params![now_iso(), id],
    )?;
    Ok(())
}

pub fn latest_reset_created_at(conn: &Connection, user_id: i64) -> AppResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT created_at FROM password_reset_tokens WHERE user_id = ?1 ORDER BY id DESC LIMIT 1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?)
}

/// Most recent unused, unexpired-by-time reset token for a user.
pub fn latest_reset_token(conn: &Connection, user_id: i64) -> AppResult<Option<ResetTokenRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {RESET_TOKEN_COLS} FROM password_reset_tokens
                 WHERE user_id = ?1 AND used_at IS NULL ORDER BY id DESC LIMIT 1"
            ),
            params![user_id],
            map_reset_token,
        )
        .optional()?)
}

/// Rotate the stored token hash (link token -> flow token after email verification).
pub fn update_reset_token_hash(conn: &Connection, id: i64, token_hash: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE password_reset_tokens SET token_hash = ?1 WHERE id = ?2 AND used_at IS NULL",
        params![token_hash, id],
    )?;
    Ok(())
}

pub fn delete_reset_token(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute("DELETE FROM password_reset_tokens WHERE id = ?1", params![id])?;
    Ok(())
}
