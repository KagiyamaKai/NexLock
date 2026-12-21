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
| 12 | Testing, audit, packaging | Core + cloud tests passing; frontend build passing; release binaries built & smoke-tested; interactive UI walkthrough + real SMTP send pending |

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
- [x] Release desktop binaries (`NEXLOCK.exe` ~7.1 MB with `custom-protocol`
      embedded UI, `nexlock-agent.exe` ~2.9 MB) and branded Windows NSIS
      installer (`target\release\bundle\nsis\NEXLOCK_0.1.0_x64-setup.exe`,
      ~3.0 MB) bundling `nexlock-agent.exe` side-by-side, silent `--minimized`
      Windows startup, `Start agent with Windows` auto-enabled on install and
      registration (shown in Onboarding checklist), update/reinstall/downgrade
      detection, and Ko-fi support links.
- [x] Uninstall authentication gate (`NEXLOCK.exe --uninstall-auth` invoked by
      NSIS `ExecWait` before removing files): requires primary auth + Google
      Authenticator / recovery code (offline) + optional email verification
      setting (`require_email_for_uninstall`).
- [x] Agent enforcement & UX upgrades: schedules (`days` + `windows` including
      overnight), `require_auth_on_launch`, periodic SHA-256 tamper check
      (`path_verified`), all-PID termination while pending/locked out,
      multi-process browser unlock (e.g. Brave), `Win+L`/sleep auto re-lock,
      global `Ctrl+Alt+L` Lock-All hotkey, and closing main window to tray
      destroys WebView2 (~47 MB Working Set / ~10.5 MB private idle).
- [x] Real-time lockout countdown (`Unlock` + `LockPrompt`), offline lockout
      reset via Google Authenticator / recovery code / Windows Hello, and cached
      app icons rendered in `Scan installed apps`.
- [x] Fresh-PC verification against a nonexistent temp `NEXLOCK_DATA_DIR`:
      auto-created `key.bin` (299 B) and `nexlock.db` (`schema_version=2`, 18
      tables, 0 users, Default/Work/Guest profiles); confirmed installer embeds
      no `.db`, `key.bin`, or `.env`.
- [x] Local SMTP seeding verified in a temporary data dir via
      `nexlock_setup.exe seed-smtp` / `smtp-status` (loads `.env`
      automatically, stores password encrypted, prints no secrets).
- [x] Minor UI polish: `CloudSyncCard` inbox label renamed to "Downloaded
      events"; `Settings.tsx` `applyAppearance` preserves unsaved
      General/Security draft edits.
- [ ] Interactive UI walkthrough: remaining screens (Protection elevated UAC
      task, Notifications, Activity Logs export, Google MFA replace/disable,
      Recovery flow).
- [x] SMTP settings seeded from `.env` into the real `%LOCALAPPDATA%\NEXLOCK`
      profile (`nexlock_setup.exe seed-smtp`, `source=custom`, encrypted at
      rest via DPAPI/AES-256-GCM).
- [ ] Send a real test email (and verify email on registration) inside the app
      to confirm Gmail delivery end-to-end.
- [x] Live cloud backend re-verified against Neon using runtime env vars only
      (`HEALTH=ok`, `smoke_test.mjs` `ALL PASSED`, `cloud_live` 1 passed in
      10.00s, `prune_test_users` removed 4 test accounts, server stopped).
- [ ] Runtime-verify Windows Hello availability on this machine.

## Known issues / open risks

- Windows Hello / live webcam hardware capture / elevated task UAC flow
  still need interactive runtime verification on a camera-equipped device.
- Intruder webcam capture uses Windows Media Foundation (`captures/*.enc`
  AES-256-GCM encrypted locally, retention-pruned); live webcam hardware frame
  grab needs interactive verification via **Settings > Security > Test camera**.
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
| `cargo test -p nexlock-core` | Pass: 33 lib + 24 security_flows + 11 offline_sync (+ 1 gated cloud_live skipped), 0 failed |
| `cargo check -p nexlock-core -p nexlock-agent` | Pass |
| `cargo check -p nexlock` (Tauri shell) | Pass |
| `npm run build` (tsc strict + vite) | Pass (`dist/` built) |
| `cloud/` cargo test | Pass: 9 unit tests |
| Cloud backend against Neon (`smoke_test.mjs`) | Pass: `ALL PASSED` (45 checks, re-verified) |
| `cloud_live` integration test (desktop core -> backend -> Neon) | Pass: 1 test in 10.00s (re-verified; 4 test accounts pruned) |
| Desktop debug build (`cargo build -p nexlock -p nexlock-agent`) | Pass (note: standalone exe requires `--features nexlock/custom-protocol`) |
| Desktop release build (`cargo build --release -p nexlock -p nexlock-agent --features nexlock/custom-protocol`) | Pass (embedded UI, `NEXLOCK.exe` ~7.1 MB, `nexlock-agent.exe` ~2.9 MB) |
| Windows NSIS installer (`npm run tauri -- build --bundles nsis`) | Pass (`NEXLOCK_0.1.0_x64-setup.exe`, 3.29 MB; UAC elevation, encrypted intruder webcam capture, `200 ms` dual watchdog, and `NEXLOCKGuard` Windows Service) |
| Release runtime smoke test & memory footprint | Pass: `0` WebView2 idle in tray (**47.3 MB** RAM / **10.5 MB** private); `--minimized` **43.1 MB** RAM / **8.6 MB** private; `ping`/`status` OK |
| Local SMTP seeding (`nexlock_setup.exe seed-smtp` / `smtp-status` in real profile) | Pass (`source=custom`, encrypted); real email send pending |
