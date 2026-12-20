use rusqlite::Connection;

/// Ordered list of schema migrations. Index + 1 is the resulting `user_version`.
pub const MIGRATIONS: &[&str] = &[M001_INITIAL, M002_CLOUD_SYNC];

/// Apply all pending migrations inside transactions.
pub fn run_migrations(conn: &Connection) -> rusqlite::Result<()> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let mut version = current.max(0) as usize;
    while version < MIGRATIONS.len() {
        let sql = MIGRATIONS[version];
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> rusqlite::Result<()> {
            conn.execute_batch(sql)?;
            conn.pragma_update(None, "user_version", (version + 1) as i64)?;
            Ok(())
        })();
        match result {
            Ok(()) => conn.execute_batch("COMMIT")?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
        version += 1;
    }
    Ok(())
}

pub fn schema_version(conn: &Connection) -> i64 {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap_or(0)
}

const M001_INITIAL: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email_verified INTEGER NOT NULL DEFAULT 0,
    email_verified_at TEXT,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authentication_methods (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    method TEXT NOT NULL CHECK(method IN ('password','pin','windows_hello')),
    enabled INTEGER NOT NULL DEFAULT 0,
    secret_hash TEXT,
    configured_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, method)
);

CREATE TABLE IF NOT EXISTS mfa_configuration (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    encrypted_totp_secret BLOB,
    enabled INTEGER NOT NULL DEFAULT 0,
    enrolled_at TEXT,
    last_accepted_counter INTEGER,
    last_verified_at TEXT
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    exe_path TEXT NOT NULL UNIQUE COLLATE NOCASE,
    exe_name TEXT NOT NULL,
    publisher TEXT,
    category TEXT NOT NULL DEFAULT 'Custom' CHECK(category IN ('Browsers','Communication','Games','Productivity','Development','Utilities','Custom')),
    icon_path TEXT,
    source TEXT NOT NULL DEFAULT 'manual' CHECK(source IN ('manual','discovered')),
    enabled INTEGER NOT NULL DEFAULT 1,
    is_locked INTEGER NOT NULL DEFAULT 1,
    exe_sha256 TEXT,
    path_verified INTEGER NOT NULL DEFAULT 1,
    added_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info','warning','critical')),
    description TEXT NOT NULL,
    app_id INTEGER REFERENCES protected_applications(id) ON DELETE SET NULL,
    metadata TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authentication_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    identifier TEXT NOT NULL,
    method TEXT NOT NULL,
    success INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'ui',
    failure_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS application_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    is_default INTEGER NOT NULL DEFAULT 0,
    is_guest INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS application_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id INTEGER NOT NULL REFERENCES protected_applications(id) ON DELETE CASCADE,
    profile_id INTEGER NOT NULL REFERENCES application_profiles(id) ON DELETE CASCADE,
    require_auth_on_launch INTEGER NOT NULL DEFAULT 1,
    lock_after_inactivity_minutes INTEGER,
    lock_after_timeout_minutes INTEGER,
    require_auth_after_startup INTEGER NOT NULL DEFAULT 0,
    schedule TEXT,
    custom_rules TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(app_id, profile_id)
);

CREATE TABLE IF NOT EXISTS notification_preferences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    auth_alerts INTEGER NOT NULL DEFAULT 1,
    suspicious_activity INTEGER NOT NULL DEFAULT 1,
    recovery_notifications INTEGER NOT NULL DEFAULT 1,
    protection_alerts INTEGER NOT NULL DEFAULT 1,
    email_enabled INTEGER NOT NULL DEFAULT 1,
    in_app_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS active_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device_label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS email_change_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    new_email TEXT NOT NULL COLLATE NOCASE,
    verification_token_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    verified_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    email_verified_at TEXT,
    mfa_verified_at TEXT
);

CREATE TABLE IF NOT EXISTS email_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    notification_type TEXT NOT NULL,
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK(delivery_status IN ('pending','sent','failed')),
    error TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_identifier ON authentication_attempts(identifier, created_at);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_method ON authentication_attempts(method, created_at);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON recovery_codes(user_id, used_at);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON active_sessions(user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON active_sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_email_verify_user ON email_verification_tokens(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_email_change_user ON email_change_requests(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON password_reset_tokens(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_protected_apps_name ON protected_applications(exe_name);
CREATE INDEX IF NOT EXISTS idx_rules_app_profile ON application_rules(app_id, profile_id);
CREATE INDEX IF NOT EXISTS idx_email_notifications_created ON email_notifications(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_notifications_user ON email_notifications(user_id);

INSERT INTO application_profiles (name, description, is_default, is_guest, created_at, updated_at)
SELECT 'Default', 'Standard protection profile', 1, 0, strftime('%Y-%m-%dT%H:%M:%SZ','now'), strftime('%Y-%m-%dT%H:%M:%SZ','now')
WHERE NOT EXISTS (SELECT 1 FROM application_profiles WHERE name = 'Default');

INSERT INTO application_profiles (name, description, is_default, is_guest, created_at, updated_at)
SELECT 'Work', 'Stricter protection for shared or work sessions', 0, 0, strftime('%Y-%m-%dT%H:%M:%SZ','now'), strftime('%Y-%m-%dT%H:%M:%SZ','now')
WHERE NOT EXISTS (SELECT 1 FROM application_profiles WHERE name = 'Work');

INSERT INTO application_profiles (name, description, is_default, is_guest, created_at, updated_at)
SELECT 'Guest', 'Guest mode - everything protected is locked', 0, 1, strftime('%Y-%m-%dT%H:%M:%SZ','now'), strftime('%Y-%m-%dT%H:%M:%SZ','now')
WHERE NOT EXISTS (SELECT 1 FROM application_profiles WHERE name = 'Guest');
"#;

/// M002: offline-first cloud sync queue + cloud inbox. The queue is local and
/// durable: rows are never discarded until the server confirms them.
const M002_CLOUD_SYNC: &str = r#"
CREATE TABLE IF NOT EXISTS sync_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    payload TEXT NOT NULL,
    client_updated_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','synced','conflict')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_attempt_at TEXT,
    last_error TEXT,
    server_sequence INTEGER,
    created_at TEXT NOT NULL,
    synced_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_sync_events_status ON sync_events(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_sync_events_created ON sync_events(created_at);

CREATE TABLE IF NOT EXISTS cloud_events_inbox (
    event_id TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    payload TEXT NOT NULL,
    client_updated_at TEXT NOT NULL,
    server_sequence INTEGER NOT NULL,
    received_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_inbox_seq ON cloud_events_inbox(server_sequence);
"#;
