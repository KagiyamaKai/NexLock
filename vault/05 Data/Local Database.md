---
title: Local Database
tags:
  - nexlock
  - database
---

# Local SQLite Database

Part of [[00 Home]]. Formal spec: `docs/DATABASE.md`. Engine: `rusqlite`
(bundled SQLite), WAL mode, file `%LOCALAPPDATA%\NEXLOCK\nexlock.db`.
Schema version is tracked with `PRAGMA user_version` (currently **2**).

## Migrations

- **M001** - core schema: 16 tables + indexes + seeded profiles (`Default`,
  `Work`, `Guest`).
- **M002_CLOUD_SYNC** - adds `sync_events` and `cloud_events_inbox`.

## Tables

| Table | Purpose |
| --- | --- |
| `users` | Local account: email, email_verified, password hash, timestamps |
| `settings` | Key/value store: appearance, security settings, SMTP, cloud state |
| `authentication_methods` | Password / PIN / Windows Hello records (hashes, enabled flags) |
| `mfa_configuration` | TOTP enabled flag, encrypted secret, enrolled/last verified, last accepted counter, pending enrollment |
| `recovery_codes` | Salted SHA-256 hashes, used_at, generation batch |
| `security_events` | Activity log (type, severity, description, app, metadata, created_at) |
| `authentication_attempts` | Attempts for lockout/rate limiting (method, identifier, success, created_at) |
| `application_profiles` | Default / Work / Guest + custom profiles |
| `protected_applications` | Protected .exe path, name, category, icon, enabled, locked, hash, path verified |
| `application_rules` | Per app + profile rules (launch/startup auth, inactivity, timeout, schedule, note) |
| `notification_preferences` | Per-user switches for alerts and channels |
| `active_sessions` | Hashed session tokens, device label, expiry, revocation |
| `email_verification_tokens` | Hashed codes/links, expiry, attempts |
| `email_change_requests` | Pending new email, verification tokens, expiry |
| `password_reset_tokens` | Recovery flow tokens and state |
| `email_notifications` | Delivery log (type, recipient, subject, status, error) |
| `sync_events` | Durable cloud sync queue (M002) - see [[Sync Queue]] |
| `cloud_events_inbox` | Pulled cloud events for review only (M002) |

## Settings keys for cloud sync

Encrypted: `cloud_access_token_enc`, `cloud_refresh_token_enc`.
Plain: `cloud_access_expires_at`, `cloud_email`, `cloud_user_id`,
`cloud_server_url`, `cloud_enabled`, `cloud_online`, `cloud_last_sync_at`,
`cloud_last_attempt_at`, `cloud_last_error`, `cloud_backoff_until`,
`cloud_failure_count`, `cloud_pull_cursor`, `cloud_device_id`.

Encrypted at rest: `smtp_password_enc`, TOTP secret, cloud tokens.

## Concurrency

A single `Mutex<Connection>` guards the connection. Lock order is kept simple:
release the database lock before network or Windows Hello prompts
(`monitoring_service::dashboard_summary` releases it before computing
notification counts; `authenticate_primary` never holds the lock during the
Hello prompt).

Related: [[Neon Schema]] · [[Sync Queue]] · [[Cryptography]]
