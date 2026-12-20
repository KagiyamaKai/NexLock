---
title: Cloud Backend
tags:
  - nexlock
  - cloud
---

# Cloud Backend (`cloud/` -> `nexlock-cloud`)

Part of [[00 Home]]. Docs: `cloud/README.md`.

Separate Cargo workspace (own `[workspace]` table, not part of the desktop
workspace). **axum 0.8 + sqlx 0.8** (`runtime-tokio-rustls`, postgres, uuid,
chrono, json, migrate, macros). Password hashing with **Argon2id** (m=19456 KiB,
t=2, p=1) and stateless **HMAC-SHA256** tokens.

## Environment (runtime only; never commit)

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | yes | PostgreSQL / Neon connection string |
| `CLOUD_TOKEN_SECRET` | yes (>= 32 chars) | Seeds domain-separated access/refresh signing keys |
| `CLOUD_BIND_ADDR` | no | Default `127.0.0.1:8787` |
| `CLOUD_ACCESS_TTL_SECONDS` | no | Default 3600 (60..86400) |
| `CLOUD_REFRESH_TTL_SECONDS` | no | Default 2592000, 30 days |
| `RUST_LOG` | no | Default `info` |

`.env.example` documents the same without real values; `dotenvy` loads `.env`
if present (gitignored).

## Startup

1. `prepare_database_url`: trims, strips `channel_binding=...` (unsupported by
   sqlx), adds `sslmode=require` for non-local hosts. Never logged.
2. Connect with a small SQLx pool (max 5, acquire timeout 15 s), 5 attempts with
   backoff (2, 4, 8, 8 s) to tolerate Neon scale-to-zero cold starts.
3. Run `sqlx::migrate!("./migrations")` (creates the 8 tables).
4. Serve with graceful Ctrl+C shutdown. Security headers `no-store`,
   `nosniff`, `no-referrer`. Body limit 1 MB.

## Tokens

- Format: `nxc1.<base64url(payload)>.<base64url(hmac)>`; payload JSON claims
  `{sub (user UUID), email, typ, iat, exp, jti}`.
- Keys: `HMAC(secret, "nexlock-cloud-access-v1")` and
  `HMAC(secret, "nexlock-cloud-refresh-v1")` - a refresh token can never be
  accepted as an access token (verified by unit tests).
- Access token: 1 h default. Refresh token: 30 days; `/v1/auth/refresh` checks
  the user still exists and mints a new access token.

## Security properties

- Login reveals nothing about account existence: unknown emails run a dummy
  Argon2 verification and return the same 401.
- Register returns 409 for duplicate emails (lowercased unique index).
- The DB URL, tokens, and passwords are never logged.
- Argon2 runs in `spawn_blocking`.

## Sync semantics

- **Push idempotency**: `UNIQUE (user_id, event_id)`. Replay returns
  `status: "duplicate"` with the original sequence/conflict flag.
- **Conflict**: incoming event whose `clientUpdatedAt` is strictly older than
  the newest stored `clientUpdatedAt` for the same `(entity_type, entity_id)`
  (including earlier events in the same batch) is stored with `conflict = true`
  and acked as `status: "conflict"`. Nothing is overwritten or dropped.
- **Projections**: `security_event` items are mirrored into `security_events`;
  `account_settings` upserts the newest snapshot into `account_settings`.
- **Pull**: `server_sequence > afterSequence` ordered ascending, `limit`
  clamped 1..500 (default 100), fetches `limit + 1` to compute `hasMore`.
  `nextSequence` is the max returned sequence (or `afterSequence`).
- **Batch limits**: max 100 events per push; UUID event ids; RFC 3339
  timestamps; labels validated.

## Health

`GET /health` -> `200 {status:"ok", service:"nexlock-cloud", database:"ok"}` or
`503` with `database:"unreachable"` when the database does not answer within
8 s.

## Verified against Neon

> [!success] Live verification
> The release binary connected to the Neon project (migration applied), then
> passed a 45-check Node smoke test covering health, validation, register, 409
> duplicate, bad login 401, case-insensitive login, refresh, token-kind
> rejection, push accepted/conflict/duplicate, malformed events, pull ordering,
> cursor, pagination, account isolation and batch limit.

Related: [[Cloud API Reference]] · [[Neon Schema]] · [[Offline-First Design]] · [[Cloud Sync Client]]
