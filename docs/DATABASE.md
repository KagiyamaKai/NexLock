# NEXLOCK - Database Design

SQLite via `rusqlite` (bundled). Location: `%LOCALAPPDATA%\NEXLOCK\nexlock.db`.
Pragmas on every connection: `journal_mode=WAL`, `foreign_keys=ON`,
`busy_timeout=5000`, `synchronous=NORMAL`.

Migrations: numbered SQL files embedded in the binary, tracked with
`PRAGMA user_version`, each applied inside a transaction. Security-sensitive
multi-row operations (registration + token, recovery + session revocation,
recovery-code regeneration, MFA enable/disable) run in explicit transactions.

All timestamps are UTC ISO-8601 strings (`YYYY-MM-DDTHH:MM:SSZ`). IDs are
`INTEGER PRIMARY KEY`. Emails are stored lower-cased, `UNIQUE COLLATE NOCASE`.

## Tables

### users
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| email | TEXT NOT NULL UNIQUE COLLATE NOCASE | registered address |
| email_verified | INTEGER NOT NULL DEFAULT 0 | 0/1 |
| email_verified_at | TEXT NULL | |
| password_hash | TEXT NOT NULL | Argon2id PHC string |
| created_at | TEXT NOT NULL | |
| updated_at | TEXT NOT NULL | |

### settings
| Column | Type | Notes |
| ------ | ---- | ----- |
| key | TEXT PK | e.g. `theme`, `smtp_host`, `smtp_password_enc` |
| value | TEXT NOT NULL | JSON scalar/object; secrets encrypted |
| updated_at | TEXT NOT NULL | |

### authentication_methods
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE | |
| method | TEXT NOT NULL CHECK(method IN ('password','pin','windows_hello')) | |
| enabled | INTEGER NOT NULL DEFAULT 0 | |
| secret_hash | TEXT NULL | Argon2id PHC for PIN; NULL otherwise |
| configured_at | TEXT NULL | |
| updated_at | TEXT NOT NULL | |
| | | UNIQUE(user_id, method) |

### mfa_configuration
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE | |
| encrypted_totp_secret | BLOB NULL | AES-256-GCM(DEK): nonce(12) \|\| ciphertext \|\| tag(16) |
| enabled | INTEGER NOT NULL DEFAULT 0 | |
| enrolled_at | TEXT NULL | |
| last_accepted_counter | INTEGER NULL | replay protection |
| last_verified_at | TEXT NULL | |

### recovery_codes
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE | |
| code_hash | TEXT NOT NULL | hex SHA-256(salt \|\| normalized code) |
| salt | TEXT NOT NULL | per-code random salt (hex) |
| used_at | TEXT NULL | single-use |
| created_at | TEXT NOT NULL | batch timestamp |

### security_events
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NULL REFERENCES users(id) ON DELETE SET NULL | |
| event_type | TEXT NOT NULL | see list below |
| severity | TEXT NOT NULL CHECK(severity IN ('info','warning','critical')) | |
| description | TEXT NOT NULL | human-readable, no secrets |
| app_id | INTEGER NULL REFERENCES protected_applications(id) ON DELETE SET NULL | |
| metadata | TEXT NULL | JSON, sanitized (never credentials/codes) |
| created_at | TEXT NOT NULL | |

Event types: `account_created`, `email_verification_sent`,
`email_verified`, `email_change_requested`, `email_changed`,
`login_success`, `login_failed`, `auth_locked_out`, `password_changed`,
`password_reset_completed`, `pin_set`, `pin_changed`, `pin_removed`,
`pin_failed`, `hello_verified`, `hello_failed`, `mfa_enrolled`, `mfa_verified`,
`mfa_failed`, `mfa_disabled`, `mfa_replaced`, `recovery_code_used`,
`recovery_codes_regenerated`, `recovery_email_sent`, `recovery_email_verified`,
`recovery_totp_verified`, `recovery_totp_failed`, `app_protected`,
`app_unprotected`, `app_rule_changed`, `app_launch_blocked`,
`app_access_denied`, `app_unlocked`, `protection_started`, `protection_paused`,
`protection_resumed`, `lock_all`, `settings_changed`, `smtp_changed`,
`suspicious_activity`, `path_verification_failed`, `session_revoked`.

### authentication_attempts
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NULL REFERENCES users(id) ON DELETE SET NULL | |
| identifier | TEXT NOT NULL | email (lower) or `local` |
| method | TEXT NOT NULL | password, pin, hello, totp, recovery_code, email_code |
| success | INTEGER NOT NULL | |
| source | TEXT NOT NULL | `ui`, `agent`, `recovery` |
| failure_reason | TEXT NULL | short code only |
| created_at | TEXT NOT NULL | |

### application_profiles
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| name | TEXT NOT NULL UNIQUE | Default, Work, Guest, custom |
| description | TEXT NULL | |
| is_default | INTEGER NOT NULL DEFAULT 0 | |
| is_guest | INTEGER NOT NULL DEFAULT 0 | |
| created_at | TEXT NOT NULL | |
| updated_at | TEXT NOT NULL | |

### protected_applications
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| name | TEXT NOT NULL | display name |
| exe_path | TEXT NOT NULL UNIQUE COLLATE NOCASE | normalized absolute path |
| exe_name | TEXT NOT NULL | lower-case file name (fast pre-filter) |
| publisher | TEXT NULL | from version info / signature |
| category | TEXT NOT NULL DEFAULT 'Custom' CHECK(category IN ('Browsers','Communication','Games','Productivity','Development','Utilities','Custom')) | |
| icon_path | TEXT NULL | PNG under %LOCALAPPDATA%\NEXLOCK\icons |
| source | TEXT NOT NULL DEFAULT 'manual' | `manual` / `discovered` |
| enabled | INTEGER NOT NULL DEFAULT 1 | |
| is_locked | INTEGER NOT NULL DEFAULT 1 | |
| exe_sha256 | TEXT NULL | recorded at add time for path verification |
| path_verified | INTEGER NOT NULL DEFAULT 1 | 0 after a mismatch event |
| added_at | TEXT NOT NULL | |
| updated_at | TEXT NOT NULL | |

### application_rules
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| app_id | INTEGER NOT NULL REFERENCES protected_applications(id) ON DELETE CASCADE | |
| profile_id | INTEGER NOT NULL REFERENCES application_profiles(id) ON DELETE CASCADE | |
| require_auth_on_launch | INTEGER NOT NULL DEFAULT 1 | |
| lock_after_inactivity_minutes | INTEGER NULL | NULL = off |
| lock_after_timeout_minutes | INTEGER NULL | NULL = off |
| require_auth_after_startup | INTEGER NOT NULL DEFAULT 0 | |
| schedule | TEXT NULL | JSON `{ "days": [1..5], "windows": [["08:00","16:00"]] }` |
| custom_rules | TEXT NULL | JSON, reserved documented options |
| updated_at | TEXT NOT NULL | |
| | | UNIQUE(app_id, profile_id) |

### notification_preferences
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE | |
| auth_alerts | INTEGER NOT NULL DEFAULT 1 | |
| suspicious_activity | INTEGER NOT NULL DEFAULT 1 | |
| recovery_notifications | INTEGER NOT NULL DEFAULT 1 | |
| protection_alerts | INTEGER NOT NULL DEFAULT 1 | |
| email_enabled | INTEGER NOT NULL DEFAULT 1 | |
| in_app_enabled | INTEGER NOT NULL DEFAULT 1 | |
| updated_at | TEXT NOT NULL | |

### active_sessions
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE | |
| token_hash | TEXT NOT NULL UNIQUE | SHA-256 of random 32-byte token |
| device_label | TEXT NOT NULL | e.g. `Windows desktop` |
| created_at | TEXT NOT NULL | |
| last_seen_at | TEXT NOT NULL | |
| expires_at | TEXT NOT NULL | |
| revoked_at | TEXT NULL | |

### email_verification_tokens
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE | |
| token_hash | TEXT NOT NULL | SHA-256 of link token (hex) |
| code_hash | TEXT NOT NULL | HMAC-SHA256(pepper, code) hex |
| expires_at | TEXT NOT NULL | |
| used_at | TEXT NULL | single-use |
| attempts | INTEGER NOT NULL DEFAULT 0 | max 5 |
| created_at | TEXT NOT NULL | also drives resend cooldown |

### email_change_requests
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE | |
| new_email | TEXT NOT NULL COLLATE NOCASE | |
| verification_token_hash | TEXT NOT NULL | |
| code_hash | TEXT NOT NULL | |
| expires_at | TEXT NOT NULL | |
| verified_at | TEXT NULL | |
| attempts | INTEGER NOT NULL DEFAULT 0 | |
| created_at | TEXT NOT NULL | |

### password_reset_tokens
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE | |
| token_hash | TEXT NOT NULL | |
| code_hash | TEXT NOT NULL | |
| expires_at | TEXT NOT NULL | |
| used_at | TEXT NULL | single-use |
| attempts | INTEGER NOT NULL DEFAULT 0 | |
| created_at | TEXT NOT NULL | |
| email_verified_at | TEXT NULL | step 4 completed |
| mfa_verified_at | TEXT NULL | step 6 completed (TOTP or recovery code) |

### email_notifications
| Column | Type | Notes |
| ------ | ---- | ----- |
| id | INTEGER PK | |
| user_id | INTEGER NULL REFERENCES users(id) ON DELETE SET NULL | |
| notification_type | TEXT NOT NULL | registration, verification_success, password_reset, mfa_enrolled, mfa_removed, mfa_replaced, email_changed, recovery_codes_regenerated, suspicious_activity, security_config_changed, test |
| recipient_email | TEXT NOT NULL | |
| subject | TEXT NOT NULL | |
| delivery_status | TEXT NOT NULL CHECK(delivery_status IN ('pending','sent','failed')) | |
| error | TEXT NULL | sanitized SMTP error, no credentials |
| created_at | TEXT NOT NULL | |
| delivered_at | TEXT NULL | |

## Indexes

- `users(email)` (unique), `security_events(created_at DESC)`,
  `security_events(event_type)`, `security_events(severity)`,
  `authentication_attempts(identifier, created_at)`,
  `authentication_attempts(method, created_at)`,
  `recovery_codes(user_id, used_at)`,
  `active_sessions(user_id, revoked_at)`, `active_sessions(token_hash)`,
  `email_verification_tokens(user_id, created_at)`,
  `email_change_requests(user_id, created_at)`,
  `password_reset_tokens(user_id, created_at)`,
  `protected_applications(exe_name)`, `application_rules(app_id, profile_id)`,
  `email_notifications(created_at)`, `email_notifications(user_id)`.

## Encryption / hashing map

| Data | Storage |
| ---- | ------- |
| Master password | Argon2id PHC string |
| PIN | Argon2id PHC string (authentication_methods.secret_hash) |
| TOTP secret | AES-256-GCM with DPAPI-wrapped DEK |
| SMTP password | AES-256-GCM with DPAPI-wrapped DEK (`settings.smtp_password_enc`) |
| Recovery codes | salted SHA-256, single-use |
| Email verification / reset codes (6-digit) | HMAC-SHA256 with DPAPI-wrapped pepper |
| Email verification / reset link tokens | SHA-256 of 256-bit random token |
| Session tokens | SHA-256 of 256-bit random token |
| Windows Hello | nothing stored (WinRT handles it) |

Plaintext codes/secrets exist only in memory and in the outbound email; they
are never written to the database, logs, or security events.

---

## 12. As-built addendum: schema version 2 (cloud sync) and Neon schema

### Local SQLite additions (migration M002_CLOUD_SYNC)

- `sync_events` - durable pending sync queue: `id`, unique `event_id`
  (UUID), `entity_type`, `entity_id`, `operation`, `payload` (JSON text),
  `client_updated_at`, `status` (`pending` / `synced` / `conflict`),
  `attempts`, `next_attempt_at`, `last_attempt_at`, `last_error`,
  `server_sequence`, `created_at`, `synced_at`.
- `cloud_events_inbox` - events pulled from other devices, keyed unique by
  `event_id` + `server_sequence`, with `received_at`. Informational only.
- `schema_version` is now 2.

Cloud client state is stored in `settings` as raw keys:
`cloud_access_token_enc`, `cloud_access_expires_at`,
`cloud_refresh_token_enc`, `cloud_email`, `cloud_user_id`, `cloud_server_url`,
`cloud_enabled`, `cloud_online`, `cloud_last_sync_at`, `cloud_last_attempt_at`,
`cloud_last_error`, `cloud_backoff_until`, `cloud_failure_count`,
`cloud_pull_cursor`, `cloud_device_id`. Token values are AES-256-GCM encrypted.

### Neon PostgreSQL schema (`cloud/migrations/0001_init.sql`)

Tables: `users`, `email_verification_tokens`, `mfa_configuration`,
`recovery_codes`, `password_reset_tokens`, `security_events`,
`account_settings`, `sync_events`. Unique `(user_id, event_id)` on
`security_events` and `sync_events`; monotonic `server_sequence` (`BIGSERIAL`)
on `sync_events` for pull pagination; `users` lower-email unique index.
`sync_events` stores one row per synced client event, including conflict
flags, and is the source of truth for push acknowledgements.

No plaintext master password, PIN, TOTP secret, recovery code, or SMTP
credential is ever written to Neon.
