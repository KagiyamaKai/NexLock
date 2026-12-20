use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::Connection;

use crate::database::migrations::run_migrations;
use crate::errors::{AppError, AppResult};

/// Thread-safe SQLite handle. All access goes through [`Db::lock`].
pub struct Db {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Db {
    /// Open (creating if needed) the database at `path` and run migrations.
    pub fn open(path: &Path) -> AppResult<Db> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).map_err(|e| AppError::Database(e.to_string()))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| AppError::Database(e.to_string()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| AppError::Database(e.to_string()))?;
        run_migrations(&conn).map_err(|e| AppError::Database(e.to_string()))?;
        Ok(Db {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
        })
    }

    /// In-memory database for tests.
    pub fn open_in_memory() -> AppResult<Db> {
        let conn = Connection::open_in_memory().map_err(|e| AppError::Database(e.to_string()))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| AppError::Database(e.to_string()))?;
        run_migrations(&conn).map_err(|e| AppError::Database(e.to_string()))?;
        Ok(Db {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::migrations::schema_version;

    #[test]
    fn migrations_create_all_tables_and_seed_profiles() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        assert_eq!(schema_version(&conn), 2);
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        for expected in [
            "active_sessions",
            "application_profiles",
            "application_rules",
            "authentication_attempts",
            "authentication_methods",
            "email_change_requests",
            "email_notifications",
            "email_verification_tokens",
            "mfa_configuration",
            "notification_preferences",
            "password_reset_tokens",
            "protected_applications",
            "recovery_codes",
            "security_events",
            "settings",
            "users",
        ] {
            assert!(tables.contains(&expected.to_string()), "missing table {expected}");
        }
        let profiles: i64 = conn
            .query_row("SELECT COUNT(*) FROM application_profiles", [], |r| r.get(0))
            .unwrap();
        assert_eq!(profiles, 3);
        // Running migrations again is a no-op.
        run_migrations(&conn).unwrap();
        assert_eq!(schema_version(&conn), 2);
    }

    #[test]
    fn file_database_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("nexlock.db");
        {
            let db = Db::open(&path).unwrap();
            let conn = db.lock();
            conn.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES ('theme','dark','2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let v: String = db
            .lock()
            .query_row("SELECT value FROM settings WHERE key='theme'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, "dark");
    }
}
