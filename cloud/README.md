# NEXLOCK cloud backend (optional)

A small Rust HTTPS/JSON service (axum + SQLx) that sits between the NEXLOCK
desktop app and Neon PostgreSQL. It is the **only** component that knows the
`DATABASE_URL`; the desktop executable and the React frontend never contain
database credentials and never talk to PostgreSQL directly.

NEXLOCK is offline-first. If this service is down, slow, or not deployed, the
desktop app continues to lock and unlock applications, enforce protection
rules, verify TOTP codes, and record local activity. Changes made while the
cloud is unreachable stay in the local SQLite sync queue and are retried with
exponential backoff.

## What is stored in the cloud

The cloud database stores only the data needed to scope and transport sync
events (see `migrations/0001_init.sql`):

| Table | Contents |
| --- | --- |
| `users` | Cloud account id, email, Argon2id password hash (of the separate *cloud* password) |
| `email_verification_tokens` | Hashed tokens, expiry, used flag (reserved for a future email service) |
| `mfa_configuration` | Metadata only (enabled flag, timestamps). TOTP secrets never leave the device |
| `recovery_codes` | Salted hashes only. Plaintext codes never leave the device |
| `password_reset_tokens` | Hashed tokens, expiry, used flag (reserved) |
| `security_events` | Projection of synced `security_event` items |
| `account_settings` | Latest non-secret settings snapshot per user |
| `sync_events` | Idempotent per-user event log with a monotonic server sequence |

NEXLOCK never uploads master passwords, PINs, Google Authenticator TOTP
secrets, recovery codes, or SMTP credentials. They remain encrypted or hashed
on the user's computer.

## Endpoints

All bodies are camelCase JSON.

| Method | Path | Auth | Body | Response |
| --- | --- | --- | --- | --- |
| GET | `/health` | none | - | `{ status, service, database }` |
| POST | `/v1/auth/register` | none | `{ email, password }` | `201 { userId, email, accessToken, refreshToken, expiresInSeconds }` (409 if exists) |
| POST | `/v1/auth/login` | none | `{ email, password }` | `200 { userId, email, accessToken, refreshToken, expiresInSeconds }` (401 invalid) |
| POST | `/v1/auth/refresh` | none | `{ refreshToken }` | `200 { accessToken, expiresInSeconds }` (401 expired) |
| POST | `/v1/sync/push` | Bearer access | `{ deviceId, events: [{ eventId, entityType, entityId, operation, payload, clientUpdatedAt }] }` | `{ acks: [{ eventId, status, serverSequence, conflict, serverUpdatedAt }] }` |
| POST | `/v1/sync/pull` | Bearer access | `{ deviceId, afterSequence, limit }` | `{ items: [...], nextSequence, hasMore }` |

Errors are `{ "error": "message" }` with an appropriate HTTP status.

### Sync semantics

- **Idempotency**: `(user_id, event_id)` is unique. Re-sending an event returns
  `status: "duplicate"` with the original server sequence. The desktop marks a
  queue row synced only after it receives `accepted` or `duplicate` for that
  exact event id.
- **Conflict**: an event whose `clientUpdatedAt` is strictly older than the
  newest stored event for the same `entityType` + `entityId` is stored with
  `conflict = true` and acknowledged as `status: "conflict"`. It is never
  silently overwritten, and the desktop keeps its local copy and surfaces the
  conflict. Events pulled from other devices are kept in a local inbox for
  review and are never auto-applied to security configuration.
- **Ordering**: `server_sequence` is monotonic per event (`BIGSERIAL`). Pull
  returns events with `server_sequence > afterSequence` in ascending order and
  `nextSequence` for the next page.
- **Tokens**: stateless HMAC-SHA256 tokens with domain separation between
  access and refresh tokens. Access tokens default to 1 hour, refresh tokens
  to 30 days. Change `CLOUD_TOKEN_SECRET` to invalidate all sessions.

## Running locally

```powershell
# 1. Set environment variables in your shell (never write them into files you commit)
$env:DATABASE_URL = "postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=require"
$env:CLOUD_TOKEN_SECRET = "<random string of at least 32 characters>"

# 2. Build and run
cargo run --release
# listening on http://127.0.0.1:8787  (health: /health)
```

Migrations in `migrations/` run automatically on startup.

Instead of exporting variables in the shell you can keep them in a local,
gitignored `.env` file (see `.env.example`). On startup the server loads `.env`
via `dotenvy` from the working directory or a parent directory, and also from
the project ancestors of the executable (for example `cloud/.env` next to
`target/`). Real process environment variables always take precedence, and
`.env` is never loaded in a way that logs its values.

In the desktop app open **Settings > Cloud sync**, enter the server URL
(`http://127.0.0.1:8787` for local runs, or your HTTPS deployment URL), save
it, and create or sign in to a cloud account. You can also set
`NEXLOCK_CLOUD_URL` in the desktop app's environment as a fallback URL.

## Deploying

Put the service behind a TLS-terminating reverse proxy or platform ingress so
the desktop connects over `https://`. Only set `DATABASE_URL` and
`CLOUD_TOKEN_SECRET` in the hosting provider's secret manager. The service
never logs the database URL or tokens.

Neon scales to zero when idle. The backend uses a small SQLx pool with an
acquire timeout and retries connection setup at startup. When the database is
unreachable, `/health` returns `503` with `database: "unreachable"`; API
routes return `500` with a generic message, and the desktop keeps working
offline.

## Tests

```powershell
cargo test
```

Unit tests cover token signing/verification, credential validation, Argon2id
hashing, and request helpers. They do not need a database.

The repository also contains an optional live integration test in
`crates/nexlock-core/tests/cloud_live.rs` that runs only when
`NEXLOCK_TEST_CLOUD_URL` points at a running backend. It registers throwaway
accounts named `nexlock-live-*@example.com` and exercises register, push, pull,
conflict, isolation, and sign-out. Remove those test accounts (and the
`nexlock-e2e-*@example.com` accounts from any manual smoke tests) with:

```powershell
cargo run --release --example prune_test_users
```

(from inside `cloud/`, with `DATABASE_URL` set in the environment).

A standalone HTTP contract smoke test is included at `cloud/scripts/smoke_test.mjs`
(Node 18+ with built-in `fetch`; no npm packages needed). With the backend
running on the default address:

```powershell
node scripts/smoke_test.mjs http://127.0.0.1:8787
```

It checks 45 behaviours (health, validation, register/login/refresh, token
kinds, push accepted/conflict/duplicate, pull ordering/pagination, account
isolation, batch limits) and prints `ALL PASSED` on success. It creates
`nexlock-e2e-*@example.com` accounts that `prune_test_users` removes.

## Honest limitations

- Email verification, MFA enrollment metadata sync, and password reset tokens
  are modelled in the schema but not exposed as cloud endpoints yet. Account
  creation and recovery are handled locally by the desktop app.
- A refresh token is stateless: signing out locally discards it, but there is
  no server-side revocation list. Rotating `CLOUD_TOKEN_SECRET` revokes all
  tokens.
- There is no server-side rate limiting; put the service behind a proxy or
  platform with request limits for public deployments.
