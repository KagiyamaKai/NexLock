# NEXLOCK - Development Progress

Last updated: 2026-12-21
Current phase: **Phases 5-12 implemented (core, agent, Tauri shell, React UI,
optional cloud backend) - verification / packaging in progress**

## Phase status

| Phase | Title | Status |
| ----- | ----- | ------ |
| 1 | Requirements analysis | Complete - see `docs/ARCHITECTURE.md`, `docs/SECURITY.md` |
| 2 | UI/UX design | Complete - see `docs/UI_UX.md` |
| 3 | Rust / Tauri architecture | Complete - see `docs/ARCHITECTURE.md` |
| 4 | SQLite database and migrations | Complete - M001 + M002 (schema version 2) |
| 5 | Authentication (password, PIN, Windows Hello, sessions) | Implemented + core tests passing |
| 6 | Google Authenticator MFA (TOTP, QR, recovery codes) | Implemented + core tests passing |
| 7 | Email verification + secure password recovery | Implemented + core tests passing |
| 8 | Windows application discovery | Implemented (Start Menu, desktop, registry uninstall scan) |
| 9 | Real application protection (agent, IPC, lock prompt) | Implemented (agent crate + IPC + lock-prompt window); runtime verification pending |
| 10 | Monitoring, security events, activity logs | Implemented + core tests passing |
| 11 | Advanced features (profiles, schedules, guest mode, notifications, cloud sync) | Implemented; intruder webcam capture NOT implemented (documented) |
| 12 | Testing, audit, packaging | Core tests passing; frontend typecheck/build passing; desktop exe build + runtime verification in progress |

## Environment baseline

- Windows 11 Pro 25H2, user account, no admin assumed for normal operation.
- Rust 1.100.1 (`stable-x86_64-pc-windows-gnu`), cargo 1.100.1.
- WebView2 Runtime present.
- Portable Node.js 26.15.1 + npm 11.21.3 at `%LOCALAPPDATA%\Programs\nodejs`.
- Portable MinGW-w64 gcc 16.2 + windres at `%LOCALAPPDATA%\Programs\mingw64\bin`.
- GNU builds with a space in the workspace path need the windres shim at
  `tools/bin/windres.exe` first on PATH.

## Architectural decisions (offline-first + Neon)

- **Local-first**: all local security (lock/unlock, password/PIN/TOTP/Hello,
  monitoring, profiles/rules, logs, lockouts, local notifications, recovery
  codes) works fully offline against local SQLite. See `docs/SECURITY.md`
  section 11 and `docs/ARCHITECTURE.md` section 11.
- **Pending sync queue**: `sync_events` in local SQLite (M002). Written in the
  same transaction as local changes when cloud sync is enabled; UUID event ids;
  never discarded; exponential backoff (30 s doubling to 1 h + jitter);
  idempotent server acks; marked synced only after explicit confirmation;
  conflicts retained as `conflict`; pulled events go to `cloud_events_inbox`
  and are never auto-applied; 30 s local timer only syncs when needed (no
  continuous pings); small "Cloud offline - changes queued" sidebar indicator.
- **Cloud backend**: separate Cargo workspace `cloud/` (`nexlock-cloud`, axum
  0.8 + sqlx 0.8 postgres runtime-tokio-rustls) with migration for 8 cloud
  tables. It is the only component that reads `DATABASE_URL` and
  `CLOUD_TOKEN_SECRET` from the environment. The desktop exe and React never
  contain PostgreSQL credentials.
- **Cloud wire protocol**: camelCase JSON on both sides; `/health`,
  `/v1/auth/register|login|refresh`, `/v1/sync/push|pull`.
- Core crate `Core::open(&Path)` / `Core::open_in_memory()`, `email_sink` test
  interceptor, 10 services, 15 repositories.

## Completed

- [x] Workspace and frontend scaffolding, icons, Tauri config, capabilities,
      deep-link plugin config.
- [x] `nexlock-core`: crypto vault (Argon2id, AES-256-GCM, DPAPI), database
      M001 + M002, repositories, email (lettre + rustls, SMTP settings,
      templates), Windows APIs (DPAPI, Hello, Toolhelp process monitor,
      startup, registry, icons), IPC (`nexlock-agent-v1` named pipe), services:
      authentication, account, mfa, email verification, recovery, protection,
      monitoring, notification, email, cloud sync.
- [x] Core tests: 29 lib unit tests, 22 `security_flows` tests, 11
      `offline_sync` tests (in-process `MockCloud` HTTP server) - all passing.
- [x] Agent `nexlock-agent.exe`: single-instance mutex, pipe server, ~100 ms
      Toolhelp32 polling with canonical path matching, terminate + lock prompt,
      prompt timeout, pause/resume, lock after timeout/inactivity, unlock via
      primary credential (+ TOTP if `require_mfa_for_unlock`), relaunch,
      suspicious activity logging for elevated processes.
- [x] Tauri shell `src-tauri/src/lib.rs`: ~95 commands, in-memory session,
      tray, single-instance, deep links, `--lock-prompt` window, 30 s local
      sync loop, `password_strength`, `app_icon_data`, `start_with_windows`
      registry sync on settings save.
- [x] React UI: all 13 screens, sidebar (collapsible, tooltips, unread badge,
      protection status, cloud-offline indicator), UI component library,
      theme/accent/reduce-motion, recovery codes panel, MFA enrollment dialog,
      cloud sync card. `npm run build` (tsc strict + vite) passes.
- [x] Cloud backend crate `cloud/`: endpoints, HMAC tokens, Argon2id cloud
      passwords, idempotent conflict-aware sync, migration, unit tests,
      `.env.example`, README.
- [x] Docs updated with as-built addenda: `docs/ARCHITECTURE.md`,
      `docs/SECURITY.md`, `docs/DATABASE.md`, `docs/UI_UX.md`; root `README.md`
      added; Obsidian vault added under `vault/`.
- [x] Local SMTP/maintenance helper `crates/nexlock-core/examples/nexlock_setup.rs`.
- [x] Cloud backend verified against Neon using runtime env vars only
      (`DATABASE_URL` / `CLOUD_TOKEN_SECRET` supplied via process environment,
      never written into files): migration applied; `cloud/scripts/smoke_test.mjs`
      passed 45/45 HTTP checks; `cargo test -p nexlock-core --test cloud_live`
      passed against the live backend + Neon (desktop core register -> queue ->
      push -> second device sign-in -> pull into inbox without auto-apply ->
      account isolation -> conflict flagged and kept -> sign-out keeps queue).
- [x] Test accounts pruned from Neon with `cloud/examples/prune_test_users.rs`.
- [x] Debug desktop binaries built with the windres shim (`target\debug\NEXLOCK.exe`,
      `target\debug\nexlock-agent.exe`); app launched in a temporary data dir,
      main window opened, agent process started, named pipe
      `\\.\pipe\nexlock-agent-v1` confirmed, `key.bin` and `nexlock.db` created.
- [ ] Interactive UI walkthrough (onboarding/unlock/dashboard adding apps).
- [ ] Seed SMTP settings through the Settings UI or helper (encrypted at rest)
      and send a real test email.
- [ ] Runtime-verify Windows Hello availability and the agent lock-prompt flow
      against a protected application.
- [ ] Commit and push the latest work (README, vault, cloud live test, helper,
      cloud docs) to `origin main` (https://github.com/KagiyamaKai/NexLock).
- [ ] Optional desktop shortcut and release packaging.

## Known issues / open risks

- Windows Hello / webcam / shell-link runtime behaviour unverified until built
  and run on the target machine.
- Intruder webcam capture is not implemented (no camera crate). UI shows an
  honest "not available in this build" state; `intruder_captures` returns an
  empty list.
- The standard agent cannot terminate elevated processes; optional elevated
  agent task requires administrator approval via Task Scheduler.
- The elevated task, tray behaviour, and autostart registry writes still need
  runtime verification.
- Cloud backend: email verification / MFA metadata / password reset cloud
  endpoints are modelled in SQL only; not exposed yet. No server-side token
  revocation list or rate limiting (documented in `cloud/README.md`).
- Neon MCP server requires the user to sign in via `/mcps`; not required for
  the backend because it uses the runtime `DATABASE_URL`.

## Security limitations (honest scope)

- NEXLOCK's app protection is **user-mode**. It does not claim tamper-proof
  protection against local administrators, malware, Safe Mode, boot media, or
  anyone who can kill processes / edit the local database.
- A non-elevated agent cannot terminate elevated ("Run as administrator")
  processes. The optional elevated-agent mode extends coverage but is still
  not a security boundary.
- Windows AppLocker is not available on Windows 11 Pro; WDAC / App Control is
  policy-based and unsuited to per-launch prompts, so it is not used.
- Store/UWP apps without a normal .exe path are not covered.
- Relaunched apps lose their original command-line arguments.
- Email verification and recovery require a configured SMTP server and network
  access; TOTP and unlocking work fully offline.
- Cloud sync is optional and must never be a single point of failure. The
  desktop never talks to Neon directly.
- The Gmail app password and Neon credentials shared in chat are treated as
  sensitive: never written into source, frontend, docs, or logs. They were
  disclosed in chat and should be rotated by the user.

## Testing results

| Area | Result |
| ---- | ------ |
| `cargo test -p nexlock-core` | Pass: 29 lib + 22 security_flows + 11 offline_sync (+ 1 gated cloud_live), 0 failed |
| `cargo check -p nexlock-core -p nexlock-agent` | Pass |
| `cargo check -p nexlock` (Tauri shell) | Pass |
| `npm run build` (tsc strict + vite) | Pass (dist built) |
| `cloud/` cargo test | Pass: 9 unit tests |
| Cloud backend against Neon (`smoke_test.mjs`) | Pass: 45/45 checks |
| `cloud_live` integration test (desktop core -> backend -> Neon) | Pass: 1 test (gated by `NEXLOCK_TEST_CLOUD_URL`) |
| Desktop debug build (`cargo build -p nexlock -p nexlock-agent`) | Pass |
| Runtime launch smoke test (window, agent process, pipe, data files) | Pass; interactive UI walkthrough pending |
