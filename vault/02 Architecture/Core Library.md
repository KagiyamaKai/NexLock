---
title: Core Library
tags:
  - nexlock
  - architecture
---

# Core Library (`crates/nexlock-core`)

Part of [[00 Home]].

Entry point `Core { db, vault, data_dir, email_sink }`:

- `Core::open(&Path)` - real local data directory.
- `Core::open_in_memory()` - tests.
- `email_sink` - `#[doc(hidden)]` test-only interceptor, always `None` in production.

## Modules

| Module | Contents |
| --- | --- |
| `security` | vault (DEK + pepper, AES-256-GCM, DPAPI), Argon2id password hashing and policy, TOTP, recovery codes, random/token helpers, rate limiter |
| `database` | connection, migrations (M001 schema, M002 cloud sync), `models`, `repositories` (15 repos incl. `sync`) |
| `email` | SMTP config/send (lettre + rustls), HTML/text templates |
| `windows` | DPAPI, Windows Hello (WinRT), Toolhelp32 process monitor, startup/registry (Run key, Task Scheduler), icon extraction, system info |
| `ipc` | `protocol.rs` (`nexlock-agent-v1` pipe, `AgentRequest`/`AgentResponse`), `pipe.rs` client/server |
| `services` | authentication, account, mfa, email_verification, recovery, protection, monitoring, notification, email, cloud_sync |
| `util` | timestamps, email validation, data dir |
| `errors` | `AppError`, `AppResult` |

## Services

- **authentication_service** - `authenticate_primary`, `login`, `validate_session`,
  `verify_reauth`, `revoke_*`, lockout logic, failed-attempt recording.
- **account_service** - settings, change password, PIN set/remove, Windows
  Hello enable/disable, sidebar collapse, public theme.
- **mfa_service** - TOTP enrollment/replace/confirm/disable, verify, recovery
  codes use/regenerate/history, MFA events, pending-enrollment timeout.
- **email_verification_service** - register, resend, verify code/link, change
  email start/resend/verify/cancel.
- **recovery_service** - start, verify email code/link, verify TOTP or recovery
  code, complete (new password + revoke sessions), cancel.
- **protection_service** - scan installed, add/remove/update apps, enable,
  rules, profiles, active profile, pause/resume, lock all, icons.
- **monitoring_service** - event list/counts, export CSV/JSON, dashboard
  summary.
- **notification_service** - in-app notifications, preferences, unread counts.
- **email_service** - test email, delivery log, `email_ready`.
- **cloud_sync_service** - status, server URL, sign in/register/out, sync_now
  (push then pull), backoff, queue/inbox views. See [[Cloud Sync Client]].

## Tests

`tests/common/mod.rs` provides `test_core()`, `verified_account()`,
`Mailbox`, TOTP helpers and reauth helpers. See [[Testing]].

Related: [[Local Database]] · [[Cryptography]] · [[Cloud Sync Client]] · [[IPC Protocol]]
