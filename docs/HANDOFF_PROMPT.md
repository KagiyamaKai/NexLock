# NEXLOCK - Handoff Prompt

Paste the section below into the next AI assistant (for example Gemini) to continue
finishing the project. It is self-contained and contains **no credentials**: ask the
project owner for the Gmail SMTP app password and Neon connection details when you reach
the SMTP / cloud verification steps, and pass them only through environment variables.

---

# Handoff: finish NEXLOCK (Windows desktop app)

You are taking over development of **NEXLOCK**, a local-first Windows 11 desktop app
that password-protects selected applications. Work in the existing repo; do not rewrite
what already works.

- Repo: https://github.com/KagiyamaKai/NexLock (branch `main`, latest pushed commit at handoff: `7501e9d`)
- Local path: `C:\Users\Yakuzo\Documents\Default Project\NEXLOCK` (note the space in the parent folder)
- Git status at handoff: clean, everything pushed.

## First: read these files

1. `README.md` (root) - overview, build, test, cloud setup, honest limitations
2. `DEVELOPMENT_PROGRESS.md` - phase status, completed items, pending checklist, test results
3. `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/DATABASE.md`, `docs/UI_UX.md` (as-built addenda at the bottom)
4. `cloud/README.md` - cloud backend API/semantics
5. Optional: `vault/00 Home.md` - Obsidian knowledge base (linked notes)

## Hard rules (do not break these)

- **Offline-first**: all local security (lock/unlock, password, PIN, Windows Hello, TOTP,
  recovery codes, monitoring, profiles/rules, logs, lockouts, local notifications) must
  keep working with no network. Cloud sync is optional and must never be a single point of
  failure or consulted for local lock/unlock decisions.
- **Never put Neon credentials in the desktop exe, React frontend, source, docs, `.env`
  files under version control, or logs.** Only the separate cloud backend (`cloud/`) reads
  `DATABASE_URL` from its runtime environment. Pass secrets via environment variables only
  and ask the user for them if they are not already set; never print them. Never commit
  `.env`, `*.db`, `key.bin`, or build outputs.
- Rust owns all security-sensitive operations. No secrets in frontend `localStorage`.
- Real icons only (Lucide React, no emojis). No fake buttons. Secure defaults.
- Preserve existing working functionality. Keep changes consistent with surrounding style.
- Update `DEVELOPMENT_PROGRESS.md` with real results only; never mark untested things as
  finished. Keep the honest limitations (user-mode agent, no webcam intruder capture, etc.).
- Do not claim something is complete until it is implemented and actually tested.

## Environment (Windows, PowerShell 5.1, no admin rights by default)

- Rust 1.100.1 `stable-x86_64-pc-windows-gnu`, cargo 1.100.1.
- GNU toolchain builds **must** prepend the windres shim before MinGW bin (the workspace path
  contains a space). For every cargo/Tauri build:

  ```powershell
  $env:Path = "C:\Users\Yakuzo\Documents\Default Project\NEXLOCK\tools\bin;$env:LOCALAPPDATA\Programs\mingw64\bin;$env:LOCALAPPDATA\Programs\nodejs;$env:USERPROFILE\.cargo\bin;$env:Path"
  ```

- Node 26 / npm 11 at `%LOCALAPPDATA%\Programs\nodejs` - use `npm.cmd` in PowerShell.
- PowerShell treats cargo stderr as error records: redirect to a file (`*> file`) and filter
  for `error`, `test result`, `Finished` instead of trusting output noise.
- `NEXLOCK_DATA_DIR` overrides the local data dir (`%LOCALAPPDATA%\NEXLOCK`). Use a temp dir
  for verification runs so the user's real data dir stays clean.

## What is already implemented and verified

Workspace: `crates/nexlock-core` (core library), `agent/` (`nexlock-agent.exe`),
`src-tauri/` (`NEXLOCK.exe`, Tauri 2), `src/` (React 18 + TS strict + Vite 6 + Tailwind v4),
`cloud/` (separate Cargo workspace `nexlock-cloud`: axum 0.8 + sqlx 0.8 + Postgres).

- Core: Argon2id password/PIN, DPAPI-wrapped DEK + AES-256-GCM vault, TOTP RFC 6238 with
  replay counter, recovery codes, email verification/recovery/change-email, SMTP (lettre +
  rustls), Windows Hello (WinRT), Toolhelp32 process monitor, startup/registry/Task Scheduler,
  icon extraction, IPC named pipe `nexlock-agent-v1`, 10 services, SQLite migrations M001 +
  M002 (`sync_events`, `cloud_events_inbox`, `PRAGMA user_version = 2`).
- Agent: single-instance mutex, ~100 ms polling, full canonical path match, terminate +
  lock prompt + relaunch, pause, lock-all, timeout/inactivity relock, TOTP when
  `require_mfa_for_unlock` is on, throttled `suspicious_activity` logging for elevated apps.
- Tauri shell: ~95 commands, in-memory session only, tray, single-instance, deep links
  (`nexlock://verify-email|recovery|email-change/<token>`), `--lock-prompt` 420x380 window,
  30 s local sync trigger loop, `startWithWindows` wired to HKCU Run on settings save.
- Frontend: all 13 screens (Onboarding, Unlock, Dashboard, Applications, Protection,
  Authentication, GoogleMfa, ActivityLogs, Notifications, Settings, Recovery, Change-email
  dialog, LockPrompt), collapsible sidebar with unread badge + cloud-offline pill,
  `CloudSyncCard`, strict typecheck clean.
- Cloud sync: durable `sync_events` queue written in the same SQLite transaction as local
  changes while `cloud_enabled`; UUID event ids; never discarded; exponential backoff
  (30 s doubling to 1 h + jitter); rows marked `synced` only on server ack `accepted` or
  `duplicate`; conflicts kept as status `conflict`; pulled events go to inbox and are never
  auto-applied; sign-out keeps the queue; sign-in backfills events.
- Cloud backend: `GET /health`, `POST /v1/auth/register|login|refresh`,
  `POST /v1/sync/push|pull` (camelCase JSON), HMAC-SHA256 domain-separated access/refresh
  tokens, Argon2id cloud password hashes, idempotent push on `(user_id, event_id)`,
  conflict flag when `clientUpdatedAt` older than newest same-entity event, migration in
  `cloud/migrations/0001_init.sql` (8 tables), `.env.example` only. It strips
  `channel_binding=...` from Neon URLs and adds `sslmode=require` for remote hosts.
- Helpers: `crates/nexlock-core/examples/nexlock_setup.rs` (`info`, `smtp-status`,
  `seed-smtp`, `test-email`; secrets only from env vars), `cloud/scripts/smoke_test.mjs`
  (45 HTTP checks), `cloud/examples/prune_test_users.rs`.
- Local secrets: the owner keeps local, gitignored `.env` files at `NEXLOCK/.env` and
  `cloud/.env` (containing `DATABASE_URL`, `CLOUD_TOKEN_SECRET`, `CLOUD_BIND_ADDR`, and
  `NEXLOCK_SMTP_*`). Both the cloud backend and the `nexlock_setup` helper load `.env`
  automatically (working directory, parents, or executable ancestors); real environment
  variables take precedence. Check for those files before asking for credentials; never
  copy their contents into tracked files, docs, logs, or chat output.

### Verified test results at handoff

- `cargo test -p nexlock-core` -> 29 lib + 22 `security_flows` + 11 `offline_sync` pass;
  `cloud_live` (gated by `NEXLOCK_TEST_CLOUD_URL`) skips when unset.
- `cloud_live` against the live backend + Neon -> 1 passed (register -> queue -> push ->
  device B sign-in -> pull into inbox without auto-apply -> account isolation -> conflict
  flagged and kept -> sign-out keeps queue).
- `cd cloud; cargo test` -> 9 unit tests pass. `cargo build --release` in `cloud/` passes.
- `cloud/scripts/smoke_test.mjs` against Neon -> 45/45 checks passed (`ALL PASSED`).
- `npm.cmd run build` (tsc strict + vite) -> passes.
- `cargo build -p nexlock -p nexlock-agent` (debug) -> passes; binaries at
  `target\debug\NEXLOCK.exe` and `target\debug\nexlock-agent.exe`.
- Runtime smoke test in a temp `NEXLOCK_DATA_DIR`: main window opened, `nexlock-agent.exe`
  started, pipe `\\.\pipe\nexlock-agent-v1` existed, `key.bin` + `nexlock.db` created.
- Test accounts from live tests were pruned from Neon (7 removed).

## What remains - finish these in order

### 1. Interactive runtime verification (the main remaining work)

Use a temp data dir for testing (e.g. `%TEMP%\nexlock_verify`), then clean up:

```powershell
$env:NEXLOCK_DATA_DIR = "$env:TEMP\nexlock_verify"
& "C:\Users\Yakuzo\Documents\Default Project\NEXLOCK\target\debug\NEXLOCK.exe"
```

If you can drive the GUI, do it; otherwise give the user precise click-by-click steps and
verify results via the DB/helper (`nexlock_setup.exe info` with the same `NEXLOCK_DATA_DIR`).

Checklist:
- [ ] Onboarding: register -> email verification (see SMTP step) -> secure account
      (PIN / Google Authenticator QR + 6-digit confirm + save recovery codes / Windows Hello)
      -> done -> Unlock screen.
- [ ] Unlock with password, PIN, and Windows Hello (TOTP too if `requireMfaForUnlock`).
- [ ] Dashboard tiles/status; Applications: Add app (e.g. `C:\Windows\System32\notepad.exe`)
      and "Scan installed apps"; enable/disable; details/rules dialog; Profiles + Guest mode.
- [ ] **Lock prompt flow**: with Notepad protected, launch Notepad -> agent closes it within
      ~100 ms -> 420x380 "Notepad is locked" window -> authenticate -> Notepad relaunches ->
      "Lock all applications" closes it again. Wrong credential shows remaining attempts /
      lockout countdown. Check Activity Logs records `app_launch_blocked`, `app_unlocked`,
      `lock_all`.
- [ ] Protection page: agent status, pause/resume (reauth), autostart toggle (verify HKCU
      `Run` value exists/removed), optional elevated task (will show UAC; only test if the
      user approves), honest limitations text.
- [ ] Notification preferences, in-app notifications + mark all read, email delivery log.
- [ ] Activity Logs: filters, expand metadata, pagination, CSV/JSON export.
- [ ] Theme/accent/reduce-motion and sidebar collapse persist across restart.
- [ ] Tray: close window hides to tray when enabled; tray menu Show / Lock all / Quit works.
- [ ] Google MFA page: replace authenticator, regenerate recovery codes, disable MFA (each
      requires reauth + TOTP), recovery code history.

### 2. SMTP (real email) - get Gmail credentials from the user / environment

The project owner has a Gmail account + app password. **Do not hardcode or print them and do
not write them into files you commit.** Ask the owner to set environment variables (or
provide them for the session) and use the helper, which stores the password DPAPI/AES-GCM
encrypted in the local DB and never prints it:

```powershell
$env:NEXLOCK_SMTP_HOST = "smtp.gmail.com"
$env:NEXLOCK_SMTP_PORT = "465"
$env:NEXLOCK_SMTP_TLS = "tls"
$env:NEXLOCK_SMTP_USERNAME = "<gmail address>"
$env:NEXLOCK_SMTP_PASSWORD = "<gmail app password, from owner>"
$env:NEXLOCK_SMTP_FROM = "<same gmail address>"
$env:NEXLOCK_SMTP_SENDER_NAME = "NEXLOCK"
# do NOT set NEXLOCK_DATA_DIR for the real profile if you want the real app configured:
& "C:\Users\Yakuzo\Documents\Default Project\NEXLOCK\target\debug\examples\nexlock_setup.exe" seed-smtp
& "...\nexlock_setup.exe" smtp-status
```

- Then in the app (or after creating + verifying an account) run `test-email` or use
  Settings > Email & SMTP > "Send test email". Confirm a real email arrives and the delivery
  log shows `sent`.
- Gmail requires From == authenticated account. Recommend the owner rotate the app password
  afterwards since it was shared in chat.
- Note: `send_test_email` requires an account with a verified email; the verification email
  is sent on `register` only if SMTP is already configured/saved. Seed SMTP before registering.

### 3. Release build + packaging

```powershell
# with shim PATH set as above
npm.cmd run build
cargo build --release -p nexlock -p nexlock-agent
```

- Outputs: `target\release\NEXLOCK.exe`, `target\release\nexlock-agent.exe` (release profile
  uses opt-level "s", lto, codegen-units 1, panic abort, strip). Keep both in one folder.
- Optionally create a desktop shortcut (ask the owner first; no admin needed for a user
  shortcut) and a `dist\` copy folder if useful. Do not commit build outputs.
- Re-run the debug/release smoke launch against a temp data dir to confirm the release
  binary starts, starts the agent, creates pipe + DB, and shows the window.

### 4. Optional live cloud re-verification (only if the owner wants or credentials change)

- The owner's Neon credentials are NOT in the repo. Ask for them for the session (or use env
  vars `DATABASE_URL`, and a random `CLOUD_TOKEN_SECRET` >= 32 chars). The Neon connection
  string is for the pooled host and includes `channel_binding=require`; the backend strips it.
  In the previous session the first supplied password failed auth and the second supplied
  password worked - ask the owner for the current valid password.
- Run the backend (`cloud\target\release\nexlock-cloud.exe` with env vars), then:

  ```powershell
  $env:Path = "$env:LOCALAPPDATA\Programs\nodejs;$env:Path"
  node cloud\scripts\smoke_test.mjs http://127.0.0.1:8787
  $env:NEXLOCK_TEST_CLOUD_URL = "http://127.0.0.1:8787"
  cargo test -p nexlock-core --test cloud_live -- --nocapture
  cd cloud; cargo run --release --example prune_test_users   # with DATABASE_URL set
  ```

- Also worth a manual end-to-end: in the running app set a cloud server URL, register a
  cloud account, click Sync now, check queue counts and "Uploaded"; optionally stop the
  backend to see "Cloud offline - changes queued", make local changes, restart backend,
  confirm sync recovers.
- Do not leave servers running or secrets in temp files/logs when done.

### 5. Final docs, commit, push

- Update `DEVELOPMENT_PROGRESS.md` (check off real results, keep pending items truthful),
  `vault/06 Development/Development Progress.md`, `vault/06 Development/Testing.md`,
  `vault/06 Development/Known Issues.md` as appropriate.
- Scan before committing: `git status`, search for any leaked secrets, ensure no `.env`,
  `*.db`, `key.bin`, `target/`, `dist/` tracked.
- Commit and push to `origin main`.

## Known minor polish items (optional, only if verified)

- `CloudSyncCard`: the pull endpoint returns all of the user's events including this
  device's own pushed events, so the inbox panel label "Downloaded from other devices" can
  be slightly misleading; consider renaming to "Downloaded events" (keep semantics).
- `Settings.tsx`: appearance changes are saved immediately by merging with `savedSettings`;
  if the user has unsaved General/Security edits, clicking a theme/accent may discard them.
  Consider preserving unsaved draft fields when applying appearance.
- Reauth dialog / general UX: check lock-prompt edge cases (lockout message from agent,
  prompt timeout at 180 s, window closes when prompt disappears).

## Honest limitations to keep documented (do not "fix" by pretending)

- Protection is user-mode; the standard agent cannot stop elevated processes or other
  users' processes; the optional elevated Task Scheduler task requires admin approval and is
  still not a security boundary. NEXLOCK never terminates unmatched processes.
- Intruder webcam capture is NOT implemented (UI shows disabled/explained; `intruder_captures`
  returns empty). Do not add fake captures.
- Cloud backend has no server-side token revocation list or rate limiting; email/MFA/password
  reset cloud endpoints exist only as SQL tables, not endpoints.
- Relaunched apps lose original command-line arguments; UWP/Store apps not covered.

## Key file references

- Shell commands + sync loop + agent spawn: `src-tauri/src/lib.rs`
- Core services: `crates/nexlock-core/src/services/` (`cloud_sync_service.rs`, `protection_service.rs`, `authentication_service.rs`, `mfa_service.rs`, `recovery_service.rs`, ...)
- Agent: `agent/src/main.rs`; IPC: `crates/nexlock-core/src/ipc/{protocol,pipe}.rs`
- Sync queue repo: `crates/nexlock-core/src/database/repositories/sync.rs`
- Frontend API wrappers (source of truth for command names/args): `src/lib/api.ts`; DTOs: `src/lib/types.ts`; app shell: `src/App.tsx`
- Cloud backend: `cloud/src/{main,auth,sync,tokens,error}.rs`, `cloud/migrations/0001_init.sql`
- Tests: `crates/nexlock-core/tests/{security_flows,offline_sync,cloud_live}.rs`, `crates/nexlock-core/tests/common/mod.rs`

When you finish, report: what you verified (with actual command output/results), what
changed, what is still pending, and any issues found. Do not claim completion for anything
you did not actually run.
