---
title: Neon Schema
tags:
  - nexlock
  - database
  - cloud
---

# Neon PostgreSQL Schema

Part of [[00 Home]]. Source: `cloud/migrations/0001_init.sql` (applied
automatically on backend startup via sqlx migrate).

## Tables (8)

| Table | Contents |
| --- | --- |
| `users` | `id UUID PK`, `email`, `password_hash` (Argon2id of the cloud password), timestamps; unique index on `lower(email)` |
| `email_verification_tokens` | `user_id`, `token_hash BYTEA`, `expires_at`, `used_at` (reserved; no endpoint yet) |
| `mfa_configuration` | Metadata only: `enabled`, `enrolled_at`, `last_verified_at` (no TOTP secrets) |
| `recovery_codes` | Salted `code_hash BYTEA`, `used_at` (reserved; plaintext codes never reach the cloud) |
| `password_reset_tokens` | Hashed tokens, expiry, used (reserved) |
| `security_events` | Projection of synced `security_event` items, unique `(user_id, event_id)` |
| `account_settings` | One row per user: latest non-secret settings JSON snapshot |
| `sync_events` | Source of truth for sync: `event_id`, `device_id`, `entity_type`, `entity_id`, `operation`, `payload JSONB`, `client_updated_at`, `server_sequence BIGSERIAL`, `server_updated_at`, `conflict BOOLEAN`; unique `(user_id, event_id)` |

## Indexes

- `users_email_lower_uidx` on `lower(email)` (unique)
- `sync_events_server_sequence_uidx` (unique), `sync_events_pull_idx (user_id, server_sequence)`, `sync_events_entity_idx (user_id, entity_type, entity_id, client_updated_at DESC)`
- `security_events_user_seq_idx (user_id, server_sequence)`
- Per-user token/code indexes for lookups and cleanup

## Never stored in Neon

- Plaintext master password, PIN, Google Authenticator TOTP secret, recovery
  codes, SMTP credentials. See [[Secrets Handling]].

## Pruning test data

The live integration tests create accounts named `nexlock-live-*@example.com`
and the Node smoke test uses `nexlock-e2e-*@example.com`. They are isolated
per-user rows and can be removed with standard SQL (`DELETE FROM users WHERE
email LIKE 'nexlock-live-%@example.com' OR email LIKE 'nexlock-e2e-%@example.com'`,
which cascades to child tables).

Related: [[Local Database]] · [[Cloud Backend]] · [[Cloud API Reference]]
