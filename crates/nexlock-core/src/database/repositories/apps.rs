use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::database::models::*;
use crate::errors::AppResult;
use crate::util::now_iso;

const APP_SELECT: &str = "SELECT a.id, a.name, a.exe_path, a.exe_name, a.publisher, a.category, a.icon_path,
        a.source, a.enabled, a.is_locked, a.exe_sha256, a.path_verified, a.added_at, a.updated_at,
        r.id, r.app_id, r.profile_id, r.require_auth_on_launch, r.lock_after_inactivity_minutes,
        r.lock_after_timeout_minutes, r.require_auth_after_startup, r.schedule, r.custom_rules, r.updated_at
 FROM protected_applications a
 LEFT JOIN application_rules r ON r.app_id = a.id AND r.profile_id = ?1";

fn map_app(row: &Row<'_>) -> rusqlite::Result<ProtectedApp> {
    let rule_id: Option<i64> = row.get(14)?;
    let rule = match rule_id {
        Some(id) => Some(AppRule {
            id,
            app_id: row.get(15)?,
            profile_id: row.get(16)?,
            require_auth_on_launch: row.get::<_, i64>(17)? != 0,
            lock_after_inactivity_minutes: row.get(18)?,
            lock_after_timeout_minutes: row.get(19)?,
            require_auth_after_startup: row.get::<_, i64>(20)? != 0,
            schedule: row.get(21)?,
            custom_rules: row.get(22)?,
            updated_at: row.get(23)?,
        }),
        None => None,
    };
    Ok(ProtectedApp {
        id: row.get(0)?,
        name: row.get(1)?,
        exe_path: row.get(2)?,
        exe_name: row.get(3)?,
        publisher: row.get(4)?,
        category: row.get(5)?,
        icon_path: row.get(6)?,
        source: row.get(7)?,
        enabled: row.get::<_, i64>(8)? != 0,
        is_locked: row.get::<_, i64>(9)? != 0,
        exe_sha256: row.get(10)?,
        path_verified: row.get::<_, i64>(11)? != 0,
        added_at: row.get(12)?,
        updated_at: row.get(13)?,
        rule,
        running: false,
    })
}

pub fn list_protected_apps(conn: &Connection, profile_id: i64) -> AppResult<Vec<ProtectedApp>> {
    let mut stmt = conn.prepare(&format!("{APP_SELECT} ORDER BY a.name COLLATE NOCASE ASC"))?;
    let rows = stmt.query_map(params![profile_id], map_app)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_protected_app(conn: &Connection, id: i64, profile_id: i64) -> AppResult<Option<ProtectedApp>> {
    Ok(conn
        .query_row(&format!("{APP_SELECT} WHERE a.id = ?2"), params![profile_id, id], map_app)
        .optional()?)
}

pub fn find_app_by_path(conn: &Connection, exe_path: &str) -> AppResult<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT id FROM protected_applications WHERE exe_path = ?1 COLLATE NOCASE",
            params![exe_path],
            |r| r.get(0),
        )
        .optional()?)
}

#[derive(Debug, Clone)]
pub struct NewProtectedApp {
    pub name: String,
    pub exe_path: String,
    pub exe_name: String,
    pub publisher: Option<String>,
    pub category: String,
    pub icon_path: Option<String>,
    pub source: String,
    pub exe_sha256: Option<String>,
}

pub fn insert_protected_app(conn: &Connection, app: &NewProtectedApp) -> AppResult<i64> {
    let now = now_iso();
    conn.execute(
        "INSERT INTO protected_applications
            (name, exe_path, exe_name, publisher, category, icon_path, source, enabled, is_locked,
             exe_sha256, path_verified, added_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 1, ?8, 1, ?9, ?9)",
        params![
            app.name,
            app.exe_path,
            app.exe_name,
            app.publisher,
            app.category,
            app.icon_path,
            app.source,
            app.exe_sha256,
            now
        ],
    )?;
    let id = conn.last_insert_rowid();
    super::sync::enqueue_if_enabled(
        conn,
        "protected_app",
        &id.to_string(),
        "create",
        serde_json::json!({
            "name": app.name,
            "exePath": app.exe_path,
            "exeName": app.exe_name,
            "publisher": app.publisher,
            "category": app.category,
            "source": app.source,
            "addedAt": now,
        }),
    );
    Ok(id)
}

pub fn update_app_metadata(
    conn: &Connection,
    id: i64,
    name: &str,
    category: &str,
    icon_path: Option<&str>,
) -> AppResult<()> {
    conn.execute(
        "UPDATE protected_applications
         SET name = ?1, category = ?2, icon_path = COALESCE(?3, icon_path), updated_at = ?4
         WHERE id = ?5",
        params![name, category, icon_path, now_iso(), id],
    )?;
    Ok(())
}

pub fn set_app_enabled(conn: &Connection, id: i64, enabled: bool) -> AppResult<()> {
    conn.execute(
        "UPDATE protected_applications SET enabled = ?1, is_locked = ?1, updated_at = ?2 WHERE id = ?3",
        params![enabled as i64, now_iso(), id],
    )?;
    super::sync::enqueue_if_enabled(
        conn,
        "protected_app",
        &id.to_string(),
        "update",
        serde_json::json!({ "enabled": enabled }),
    );
    Ok(())
}

/// Used by the agent to reflect runtime lock state / path verification.
pub fn set_app_lock_flags(conn: &Connection, id: i64, is_locked: bool, path_verified: Option<bool>) -> AppResult<()> {
    conn.execute(
        "UPDATE protected_applications
         SET is_locked = ?1, path_verified = COALESCE(?2, path_verified), updated_at = ?3
         WHERE id = ?4",
        params![is_locked as i64, path_verified.map(|v| v as i64), now_iso(), id],
    )?;
    Ok(())
}

pub fn delete_protected_app(conn: &Connection, id: i64) -> AppResult<Option<(String, Option<String>)>> {
    let row = conn
        .query_row(
            "SELECT name, icon_path FROM protected_applications WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    if let Some((name, icon)) = row {
        conn.execute("DELETE FROM protected_applications WHERE id = ?1", params![id])?;
        super::sync::enqueue_if_enabled(
            conn,
            "protected_app",
            &id.to_string(),
            "delete",
            serde_json::json!({ "name": name }),
        );
        return Ok(Some((name, icon)));
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// rules
// ---------------------------------------------------------------------------

pub fn get_rule(conn: &Connection, app_id: i64, profile_id: i64) -> AppResult<Option<AppRule>> {
    Ok(conn
        .query_row(
            "SELECT id, app_id, profile_id, require_auth_on_launch, lock_after_inactivity_minutes,
                    lock_after_timeout_minutes, require_auth_after_startup, schedule, custom_rules, updated_at
             FROM application_rules WHERE app_id = ?1 AND profile_id = ?2",
            params![app_id, profile_id],
            |r| {
                Ok(AppRule {
                    id: r.get(0)?,
                    app_id: r.get(1)?,
                    profile_id: r.get(2)?,
                    require_auth_on_launch: r.get::<_, i64>(3)? != 0,
                    lock_after_inactivity_minutes: r.get(4)?,
                    lock_after_timeout_minutes: r.get(5)?,
                    require_auth_after_startup: r.get::<_, i64>(6)? != 0,
                    schedule: r.get(7)?,
                    custom_rules: r.get(8)?,
                    updated_at: r.get(9)?,
                })
            },
        )
        .optional()?)
}

/// Ensure a default rule row exists for the (app, profile) pair.
pub fn ensure_rule(conn: &Connection, app_id: i64, profile_id: i64) -> AppResult<()> {
    conn.execute(
        "INSERT OR IGNORE INTO application_rules (app_id, profile_id, require_auth_on_launch, require_auth_after_startup, updated_at)
         VALUES (?1, ?2, 1, 0, ?3)",
        params![app_id, profile_id, now_iso()],
    )?;
    Ok(())
}

pub fn upsert_rule(conn: &Connection, app_id: i64, profile_id: i64, input: &RuleInput) -> AppResult<AppRule> {
    let now = now_iso();
    conn.execute(
        "INSERT INTO application_rules
            (app_id, profile_id, require_auth_on_launch, lock_after_inactivity_minutes,
             lock_after_timeout_minutes, require_auth_after_startup, schedule, custom_rules, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(app_id, profile_id) DO UPDATE SET
            require_auth_on_launch = excluded.require_auth_on_launch,
            lock_after_inactivity_minutes = excluded.lock_after_inactivity_minutes,
            lock_after_timeout_minutes = excluded.lock_after_timeout_minutes,
            require_auth_after_startup = excluded.require_auth_after_startup,
            schedule = excluded.schedule,
            custom_rules = excluded.custom_rules,
            updated_at = excluded.updated_at",
        params![
            app_id,
            profile_id,
            input.require_auth_on_launch as i64,
            input.lock_after_inactivity_minutes,
            input.lock_after_timeout_minutes,
            input.require_auth_after_startup as i64,
            input.schedule,
            input.custom_rules,
            now
        ],
    )?;
    let rule = get_rule(conn, app_id, profile_id)?.ok_or_else(|| crate::errors::AppError::Internal("rule missing after upsert".into()))?;
    super::sync::enqueue_if_enabled(
        conn,
        "app_rule",
        &format!("{app_id}:{profile_id}"),
        "upsert",
        serde_json::json!({
            "appId": app_id,
            "profileId": profile_id,
            "requireAuthOnLaunch": rule.require_auth_on_launch,
            "requireAuthAfterStartup": rule.require_auth_after_startup,
            "lockAfterInactivityMinutes": rule.lock_after_inactivity_minutes,
            "lockAfterTimeoutMinutes": rule.lock_after_timeout_minutes,
            "schedule": rule.schedule,
            "customRules": rule.custom_rules,
        }),
    );
    Ok(rule)
}

// ---------------------------------------------------------------------------
// profiles
// ---------------------------------------------------------------------------

fn map_profile(row: &Row<'_>) -> rusqlite::Result<Profile> {
    Ok(Profile {
        id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
        is_default: row.get::<_, i64>(3)? != 0,
        is_guest: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
        active: false,
    })
}

pub fn list_profiles(conn: &Connection, active_id: i64) -> AppResult<Vec<Profile>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, description, is_default, is_guest, created_at, updated_at
         FROM application_profiles ORDER BY is_default DESC, id ASC",
    )?;
    let rows = stmt.query_map([], map_profile)?;
    let mut out = Vec::new();
    for r in rows {
        let mut p = r?;
        p.active = p.id == active_id;
        out.push(p);
    }
    Ok(out)
}

pub fn get_profile(conn: &Connection, id: i64) -> AppResult<Option<Profile>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, is_default, is_guest, created_at, updated_at
             FROM application_profiles WHERE id = ?1",
            params![id],
            map_profile,
        )
        .optional()?)
}

pub fn get_profile_by_name(conn: &Connection, name: &str) -> AppResult<Option<Profile>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, is_default, is_guest, created_at, updated_at
             FROM application_profiles WHERE name = ?1 COLLATE NOCASE",
            params![name],
            map_profile,
        )
        .optional()?)
}

pub fn insert_profile(conn: &Connection, name: &str, description: Option<&str>) -> AppResult<i64> {
    let now = now_iso();
    conn.execute(
        "INSERT INTO application_profiles (name, description, is_default, is_guest, created_at, updated_at)
         VALUES (?1, ?2, 0, 0, ?3, ?3)",
        params![name, description, now],
    )?;
    let id = conn.last_insert_rowid();
    super::sync::enqueue_if_enabled(
        conn,
        "profile",
        &id.to_string(),
        "create",
        serde_json::json!({ "name": name, "description": description }),
    );
    Ok(id)
}

pub fn update_profile(conn: &Connection, id: i64, name: &str, description: Option<&str>) -> AppResult<()> {
    conn.execute(
        "UPDATE application_profiles SET name = ?1, description = ?2, updated_at = ?3 WHERE id = ?4",
        params![name, description, now_iso(), id],
    )?;
    super::sync::enqueue_if_enabled(
        conn,
        "profile",
        &id.to_string(),
        "update",
        serde_json::json!({ "name": name, "description": description }),
    );
    Ok(())
}

pub fn delete_profile(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute("DELETE FROM application_profiles WHERE id = ?1", params![id])?;
    super::sync::enqueue_if_enabled(
        conn,
        "profile",
        &id.to_string(),
        "delete",
        serde_json::json!({}),
    );
    Ok(())
}
