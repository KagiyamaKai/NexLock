---
title: Cloud Sync Client
tags:
  - nexlock
  - sync
  - cloud
---

# Cloud Sync Client

Part of [[00 Home]]. Source:
`crates/nexlock-core/src/services/cloud_sync_service.rs`.

HTTP client: `ureq` 2.12 with rustls + JSON, blocking. Connect timeout 5 s,
total timeout 15 s. Calls run on a blocking thread (`spawn_blocking`) from the
Tauri command / 30 s loop.

## Settings keys (local SQLite `settings`)

| Key | Encrypted? | Purpose |
| --- | --- | --- |
| `cloud_access_token_enc` | AES-256-GCM | Short-lived access token |
| `cloud_refresh_token_enc` | AES-256-GCM | Refresh token |
| `cloud_access_expires_at` | no | Access expiry (renewed 30 s early) |
| `cloud_email`, `cloud_user_id` | no | Connected account info |
| `cloud_server_url` | no | Backend base URL (`NEXLOCK_CLOUD_URL` fallback) |
| `cloud_enabled` | no | Queueing + auto-sync toggle |
| `cloud_online` | no | Last transport result |
| `cloud_last_sync_at`, `cloud_last_attempt_at`, `cloud_last_error` | no | Status display |
| `cloud_backoff_until`, `cloud_failure_count` | no | Backoff state |
| `cloud_pull_cursor` | no | Last seen `serverSequence` |
| `cloud_device_id` | no | Random UUID identifying this install |

## Functions

- `status(core) -> CloudSyncStatus`
- `set_server_url(core, raw)` - validates http/https URL, no query/fragment; does not enable sync.
- `sign_in(core, &CloudCredentials)` - 401 -> "Incorrect cloud email or password."; backfills events.
- `register(core, &CloudCredentials)` - 409 -> "already exists"; password min 8 chars client-side (server enforces 10).
- `sign_out(core)` - clears tokens, sets `cloud_enabled = false`, keeps the queue.
- `sync_now(core, force) -> SyncRunResult` - never returns `Err` for network failure; result carries status.
- `backoff_remaining_seconds`, `last_attempt_age_seconds`
- `list_queue(core, limit)`, `list_inbox(core, limit)`

## sync_now flow

1. Return early unless enabled and signed in.
2. If not forced and backoff is active -> return without contacting the server.
3. Ensure a valid access token (refresh if expired or on 401).
4. **Push** in batches of 50: `list_due` -> POST `/v1/sync/push` -> match acks
   by `eventId`:
   - `accepted` / `duplicate` -> `mark_synced(server_sequence)`
   - `conflict: true` -> `mark_conflict(server_sequence, reason)`
   - other ack -> `mark_attempt_failed` + backoff
   - missing ack -> `mark_attempt_failed` + backoff
   - batch HTTP error -> all rows in batch failed + backoff; stop.
   - loop ends when nothing is due or nothing progressed.
5. **Pull** in pages of 100: POST `/v1/sync/pull` -> `insert_inbox` each item,
   advance `cloud_pull_cursor` to max(sequence, `nextSequence`); stop when
   `hasMore` is false, items are empty, or cursor does not advance.
6. On success: `cloud_online = true`, `last_sync_at = now`, clear error/backoff/failures.

## State precedence (`CloudSyncStatus.state`)

1. `!enabled` -> `disabled` (or `signed_out` when a cloud email is still stored)
2. not signed in -> `signed_out`
3. `!online` -> `offline`
4. pending && failed -> `retrying`
5. pending -> `pending`
6. conflicts > 0 && synced == 0 -> `conflict`
7. otherwise -> `synced`

## Token refresh

A 401 on push or pull triggers one `/v1/auth/refresh`. If refresh succeeds, the
request is retried once with the new access token. If refresh fails, tokens are
cleared and sync is disabled with a message; the queue is kept.

## Register / sign-in side effects

`finish_sign_in` stores tokens, clears backoff/error, sets `online = true`,
backfills existing `security_events`, queues an `account_settings` event, and
records a local `cloud_sign_in` event (which is queued because sync is now
enabled).

Related: [[Sync Queue]] · [[Cloud API Reference]] · [[Offline-First Design]]
