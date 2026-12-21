---
title: Testing
tags:
  - nexlock
  - testing
---

# Testing

Part of [[00 Home]].

## Commands

```powershell
cargo test -p nexlock-core           # unit + security_flows + offline_sync (+ cloud_live skips without env)
npm run build                        # strict tsc + vite build
cd cloud; cargo test                 # cloud unit tests (no DB)
```

### Live cloud integration test

Runs the optional test `crates/nexlock-core/tests/cloud_live.rs` only when
`NEXLOCK_TEST_CLOUD_URL` is set:

```powershell
# terminal 1: start cloud backend with DATABASE_URL + CLOUD_TOKEN_SECRET in env
# terminal 2:
$env:NEXLOCK_TEST_CLOUD_URL = "http://127.0.0.1:8787"
cargo test -p nexlock-core --test cloud_live -- --nocapture
```

What it verifies against the real backend + Neon:

- register a fresh cloud account, signed in, initial state `pending`
- duplicate registration rejected ("already exists")
- adding a protected app queues events in the same transaction
- forced `sync_now` pushes them, all rows `synced`, state `synced`
- second forced sync pushes nothing (idempotent)
- wrong cloud password rejected ("Incorrect cloud email or password.")
- device B signs in, pulls device A's events into its inbox, and **does not**
  auto-apply them locally
- a third cloud account sees none of device A's events (isolation)
- an artificially older queued event for the same app is acknowledged as
  `conflict` and kept with status `conflict`
- sign-out keeps queued rows

## Test suites

| Suite | Location | Coverage |
| --- | --- | --- |
| Lib unit tests (29) | `crates/nexlock-core/src/**` | crypto, TOTP, password policy, migrations, IPC round-trip, repos, etc. |
| `security_flows` (22) | `tests/security_flows.rs` | registration/verification, login/lockout, PIN, MFA enroll/verify/replay/disable/replace, recovery via TOTP or recovery code, email change, reauth matrix, sessions |
| `offline_sync` (11) | `tests/offline_sync.rs` | queue-only-when-enabled, UUID ids, outage no-discard, backoff, ack-before-synced, duplicate/conflict, inbox no-auto-apply, sign-out retention, backfill, unreachable-cloud local security |
| `cloud_live` (1, gated) | `tests/cloud_live.rs` | real backend + Neon end-to-end |
| Cloud unit tests (9) | `cloud/src/**` | token signing/kind separation/tamper/expiry, email & password policy, Argon2id hash/verify, sync label/timestamp validation, DB URL cleanup |
| Node smoke test (45 checks) | `cloud/scripts/smoke_test.mjs` | full HTTP contract against Neon |

Remove throwaway accounts (`nexlock-live-*@example.com`, `nexlock-e2e-*@example.com`)
with `cargo run --release --example prune_test_users` from `cloud/`.

## Test helpers

`tests/common/mod.rs`: `test_core()` (in-memory core + mailbox), `verified_account()`,
`configure_email`, `Mailbox`, `totp_fresh`, `enable_mfa`, `reauth_password`,
`clear_resend_cooldown`, `reset_totp_replay`, `extract_code`, `extract_link_token`.

The `Mailbox` captures outbound email through `Core.email_sink` (never set in
production).

## Last known results

> [!success] Passing
> - `cargo test -p nexlock-core`: 30 + 24 + 11 passed (+ 1 live gated/skipped)
> - `cloud_live` against Neon via the local backend (re-verified): 1 passed (10.00s)
> - Cloud `cargo test`: 9 passed
> - Node E2E against Neon (re-verified): `ALL PASSED` (45 checks; 4 test users pruned)
> - `npm run build`: passed (after UI + Onboarding checklist updates)
> - Release desktop binaries & NSIS installer (`NEXLOCK_0.1.0_x64-setup.exe`, ~3.0 MB) built and verified: `--minimized` silent tray boot (~8.6 MB private), idle tray WebView2 release (~10.5 MB private), fresh-PC DB auto-creation (`nexlock.db` v2 + `key.bin`), `--uninstall-auth` empty-DB exit 0
> - SMTP seeded from `.env` into real `%LOCALAPPDATA%\NEXLOCK` (`source=custom`, encrypted)

Related: [[Development Progress]] · [[Known Issues]] · [[Build Notes]]
