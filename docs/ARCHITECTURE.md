# NEXLOCK - Architecture

## 1. Requirements analysis

NEXLOCK is a local-first Windows desktop security utility for one local user
account. It combines:

1. **Account security** - registered email + email verification, master
   password (Argon2id), optional PIN (4-12 digits), Windows Hello, Google
   Authenticator TOTP (RFC 6238), single-use recovery codes, recovery flow.
2. **Application protection** - a background agent that intercepts launches of
   selected executables, blocks them, and asks for primary authentication
   before relaunching them.
3. **Visibility** - security events, activity log with filters/search/export,
   notification centre and email notifications.
4. **Polish** - minimalist Windows 11-style UI (React + Tailwind + Lucide).

### Scope decisions

| Topic | Decision |
| ----- | -------- |
| Accounts | Single local account (schema allows one row in `users`). |
| Email | Required at registration; verified before protection is enabled. |
| Unlock factor | Normal app unlock = primary auth: password, PIN, or Windows Hello. Email/TOTP are not requested on every unlock (per spec). An opt-in setting can require TOTP on unlock. |
| MFA | TOTP is required for sensitive operations (see matrix in `SECURITY.md`). |
| Recovery | Email code + TOTP (or single-use recovery code) + new password. Email alone never disables MFA. |
| Protection | User-mode agent process + Toolhelp polling + lock-prompt window. No fake claims. |
| Network | Only outgoing SMTP for verification/notification email. No telemetry. |
| Theme | Light / Dark / Follow Windows, persisted in the database. |
| Language | English UI first; language preference stored, i18n-ready. |

## 2. Workspace layout

The prompt's suggested layout is refined into a Cargo workspace so the
protection agent does not link the whole Tauri/WebView stack:

```
NEXLOCK/
  Cargo.toml                  workspace members: crates/nexlock-core, src-tauri, agent
  package.json                Vite + React + TS + Tailwind + Tauri CLI
  DEVELOPMENT_PROGRESS.md
  docs/                       ARCHITECTURE, UI_UX, DATABASE, SECURITY
  crates/nexlock-core/src/
    lib.rs
    errors.rs
    state.rs
    database/
      connection.rs  migrations.rs  models.rs  repositories.rs
    security/
      password.rs  pin.rs  totp.rs  encryption.rs  recovery_codes.rs
      email_tokens.rs  rate_limiter.rs  validation.rs
    email/
      mod.rs  smtp.rs  templates.rs  verification.rs  notifications.rs
    services/
      authentication_service.rs  mfa_service.rs  email_verification_service.rs
      email_service.rs  recovery_service.rs  protection_service.rs
      monitoring_service.rs  notification_service.rs
    windows/
      application_discovery.rs  process_monitor.rs  windows_hello.rs
      startup.rs  protection.rs  icons.rs  system_info.rs
    ipc/
      mod.rs  protocol.rs  pipe.rs
  agent/
    Cargo.toml
    src/main.rs               nexlock-agent.exe (no console window)
  src-tauri/
    Cargo.toml
    tauri.conf.json
    capabilities/default.json
    icons/
    src/
      main.rs
      lib.rs
      commands/
        dashboard.rs  applications.rs  authentication.rs  mfa.rs
        email.rs  recovery.rs  security.rs  settings.rs  notifications.rs
        protection.rs
      tray.rs
  src/                        React frontend
    main.tsx  App.tsx  index.css
    components/ui/            shadcn-style primitives (Radix + Tailwind)
    components/               Sidebar, PageHeader, StatusTile, CodeInput, QrCode, ...
    pages/                    Dashboard, Applications, Protection, Authentication,
                              GoogleMFA, ActivityLogs, Notifications, Settings,
                              Onboarding, Unlock, Recovery, LockPrompt
    hooks/                    useTheme, useBackendEvent, useCountdown, useAuthGuard
    services/                 typed wrappers around invoke()
    types/                    shared TS types mirroring Rust DTOs
    assets/                   logo svg, app icon
```

## 3. Runtime processes

| Process | Role | Lifecycle |
| ------- | ---- | --------- |
| `NEXLOCK.exe` (Tauri) | UI windows, Tauri commands, tray. Spawns/connects to agent. | Started by user / tray / autostart. |
| `nexlock-agent.exe` | Background protection: process monitoring, IPC server, relaunch, autostart entry. | Single instance (`Local\NEXLOCK_Agent` mutex). Started by NEXLOCK.exe, autostart (`HKCU\...\Run`), or stays after UI closes. |
| WebView2 | Renders the React UI. | Managed by Tauri. |

### IPC (agent <-> UI)

- Windows named pipe `\\.\pipe\nexlock-agent-v1` (via `interprocess` crate),
  newline-delimited JSON.
- Agent -> UI: `BlockedLaunch { app_id, name, path, at }`,
  `ProtectionState { running, elevated, locked_all, profile }`,
  `AgentEvent { kind, message }`.
- UI -> agent: `Unlock { request_id, app_id, method, credential, totp? }`,
  `LockAll`, `Pause { credential, totp? }`, `Resume`, `Reload`, `Status`.
- **Verification happens in the agent** (using `nexlock-core`), never in the
  frontend. The UI only collects the credential over the pipe.
- If a locked app is launched while the UI is closed, the agent spawns
  `NEXLOCK.exe --lock-prompt <app_id>`; the single-instance plugin forwards the
  arguments to a running instance, which opens the compact lock-prompt window.

## 4. Application protection design

### 4.1 Mechanism evaluation

| Mechanism | Admin needed | Password prompt on launch | Verdict |
| --------- | ------------ | ------------------------- | ------- |
| Toolhelp32 polling + TerminateProcess + auth prompt | No | Yes | **Used** as the user-mode monitor. |
| WMI `Win32_ProcessStartTrace` | Yes | - | Optional elevated fast path only; not required. |
| AppLocker | Yes | No (allow/deny only) | Not available on Win11 Pro (Enterprise/Education only). Not used. |
| WDAC / App Control for Business | Yes | No (policy allow/deny, no interactive unlock) | Documented as unsuitable for per-launch password UX. Not used. |
| IFEO / debugger hijack | Yes | No | Not used (fragile, system-wide side effects). |

### 4.2 Agent loop

1. Load protected apps + active profile rules + schedules from SQLite
   (re-read every ~2 s and on `Reload`).
2. Every ~100 ms take a Toolhelp32 snapshot, pre-filter by exe file name
   (cheap), then `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
   `QueryFullProcessImageNameW` and compare normalized full paths
   (case-insensitive, canonicalized) against enabled apps.
3. First scan after agent start: apps already running are treated as unlocked
   until they exit, unless the app rule has `require_auth_after_startup`.
4. On a locked process:
   - If it is in the `unlocked` set and within timeout/inactivity limits: allow.
   - Otherwise `TerminateProcess` (only PIDs whose image path matched) and emit
     `BlockedLaunch` (deduplicated per app while a prompt is pending).
   - Log `app_launch_blocked` / `app_access_denied` events.
5. `Unlock` request verified -> add exe path to `unlocked` -> relaunch the exe
   with its own directory as working dir (no original arguments).
6. `unlocked` entries are pruned when no process of that exe is running.
7. Lock-after-inactivity: `GetLastInputInfo` system idle >= configured minutes
   -> clear `unlocked` and terminate running protected apps.
   Lock-after-timeout: unlock timestamp + N minutes -> same.
8. Schedules: per-rule JSON `{ days: [0..6], windows: [["08:00","16:00"]] }`;
   outside windows the app is treated as locked.
9. `LockAll`: clear `unlocked`, terminate all running protected apps.

### 4.3 Tamper detection & path verification

- Store canonical exe path + SHA-256 of the exe at add time (optional
  `path_verified` flag); on scan, if the file is missing or hash changed, emit
  a `warning` security event and mark the app `unverified` in the UI.
- Agent heartbeat over the pipe; UI shows "Protection: running/stopped".
- Honest limitation: a local administrator can stop the agent or edit the DB.

### 4.4 Elevated mode (optional, documented)

- Settings/Protection offers "Install elevated agent" which creates a Task
  Scheduler task (`schtasks /RL HIGHEST`) requiring one UAC confirmation.
- Only then can the agent also terminate elevated processes and optionally use
  WMI process-start events. Still not a security boundary.

## 5. Security core (in `nexlock-core`)

| Concern | Implementation |
| ------- | -------------- |
| Master password | Argon2id v19, PHC string, m=19456 KiB, t=2, p=1, 16-byte random salt. Strength: min 10 chars, mix rules, common-pattern rejection. |
| PIN | 4-12 digits, Argon2id hashed, same lockout policy; trivial patterns rejected. |
| Windows Hello | WinRT `UserConsentVerifier` (`CheckAvailabilityAsync`, `RequestVerificationAsync`). No biometric data stored. Fallback password/PIN. |
| Key hierarchy | Random 32-byte DEK, wrapped with DPAPI (`CryptProtectData`, CurrentUser, UI forbidden) and stored in `%LOCALAPPDATA%\NEXLOCK\key.bin`. DEK encrypts TOTP secret and SMTP password with AES-256-GCM (12-byte random nonce, tag appended). |
| Token pepper | Random 32-byte pepper, DPAPI-wrapped in the same key file; used for HMAC-SHA256 of low-entropy codes (6-digit). |
| TOTP | RFC 6238 HMAC-SHA1, 30 s step, 6 digits, ±1 step drift, secret 20 random bytes base32; `otpauth://totp/NEXLOCK:<email>?secret=...&issuer=NEXLOCK`. Replay: accept only counter > `last_accepted_counter`. |
| Recovery codes | 10 codes, 12 chars from a 32-char unambiguous alphabet (`XXXX-XXXX-XXXX`), single-use (`used_at`), SHA-256(salt||code) stored; regenerating replaces all codes in a transaction. |
| Email codes / tokens | 6-digit CSPRNG code (rejection sampling) + 32-byte link token. Only hashes stored (HMAC pepper for code, SHA-256 for token). Expiry, single-use, attempt limit, resend cooldown. |
| Sessions | Random 32-byte session token, SHA-256 stored in `active_sessions`; revoked on password reset / change / recovery / manual revoke. |
| Rate limits | DB-backed: auth lockout (5 fails -> 5 min, configurable), TOTP (5 / 5 min), email code (5 attempts/token), resend cooldown 60 s, recovery cooldown. |

## 6. Email subsystem

- `lettre` with rustls (no OpenSSL), implicit TLS 465 or STARTTLS 587.
- SMTP config (host, port, username, password, sender email, sender name, TLS
  mode) stored in `settings` with the password AES-GCM encrypted by the DEK.
  Can also be seeded from environment variables (`NEXLOCK_SMTP_*`) for
  deployment; never exposed to the frontend in plaintext.
- Gmail preset: `smtp.gmail.com:465`, user `yakuzo12690@gmail.com`, From must
  equal the authenticated account.
- HTML + plain-text templates: verification email (logo, welcome, registered
  address, 6-digit code, Verify Email button to `nexlock://verify-email?...`,
  expiry, security notice, "if you did not request this" note) and
  notification emails (no secrets).
- Every send is recorded in `email_notifications` (pending/sent/failed).
- Deep link `nexlock://` registered via `tauri-plugin-deep-link`; code entry is
  always available as fallback.

## 7. Tauri backend

- Commands grouped per module (`commands/*.rs`), all returning
  `Result<T, ApiError>` with sanitized messages.
- `state.rs`: `AppState { db: Db, vault: KeyVault, agent: AgentClient, session: Mutex<SessionState> }`.
- Every sensitive command takes the current session and checks reauth
  timestamps; frontend never decides authorization.
- Tauri plugins: `single-instance`, `deep-link`, optional `dialog` (export),
  tray icon via `tauri::tray`.
- CSP locked down in `tauri.conf.json`; no remote content loaded.

## 8. Frontend

- React 18 + TypeScript + Vite, Tailwind CSS v4 (`@tailwindcss/vite`),
  shadcn/ui-style components on Radix primitives, `lucide-react` icons only
  (no emojis anywhere).
- State: small typed API layer (`services/`) over `invoke`; theme class on
  `<html>`; no secrets in localStorage (theme is persisted server-side in DB).
- Routes: hash-based page state in `App.tsx`; onboarding / unlock gate shown
  when the backend reports `account_state`.
- Lock-prompt is a separate Tauri window (`label: "lock-prompt"`) rendering
  `LockPrompt.tsx` with a compact layout.

## 9. Dependencies (planned)

Rust: `tauri 2`, `tauri-plugin-single-instance`, `tauri-plugin-deep-link`,
`rusqlite` (bundled), `argon2`, `aes-gcm`, `sha2`, `hmac`, `rand`, `base32`,
`qrcode`, `lettre` (tokio1-rustls), `tokio`, `serde`, `serde_json`,
`windows` (Win32 APIs + WinRT `Security_Credentials_UI`), `interprocess`,
`thiserror`, `chrono`/`time`, `url`, `image`, `tempfile` (dev).

Frontend: `react`, `react-dom`, `typescript`, `vite`, `@vitejs/plugin-react`,
`tailwindcss`, `@tailwindcss/vite`, `lucide-react`, `@radix-ui/*` primitives,
`clsx`, `tailwind-merge`, `class-variance-authority`, `sonner`,
`@tauri-apps/api`, `@tauri-apps/cli`.

## 10. Build sequence after approval

1. Install Node LTS; scaffold `NEXLOCK` (npm + Cargo workspace + Tauri 2).
2. Verify a minimal Tauri build on the GNU toolchain (fallback: MSVC Build Tools).
3. Phase 5-7 core crates + tests (auth, MFA, email, recovery).
4. Phase 8-9 discovery + agent + IPC + lock-prompt.
5. Phase 10-11 UI pages, monitoring, advanced features.
6. Phase 12 test pass, audit, release build, shortcut.

---

## 11. As-built addendum: offline-first architecture and cloud sync

This section records what was actually implemented after Phases 5-12 and the
offline-first / Neon cloud requirement. Sections 1-10 remain the design intent.

### Workspace as built

```
NEXLOCK/
  Cargo.toml                 workspace: crates/nexlock-core, agent, src-tauri
  crates/nexlock-core/       core library: security, database, repositories,
                             email, windows, ipc, services, util
  agent/                     nexlock-agent.exe (single-instance user-mode agent)
  src-tauri/                 NEXLOCK.exe (Tauri 2 shell, tray, commands)
  src/                       React + TypeScript + Vite + Tailwind v4 frontend
  cloud/                     SEPARATE crate/workspace: optional axum + sqlx
                             HTTPS/JSON backend in front of Neon PostgreSQL
  tools/                     windres shim for GNU builds with spaces in paths
  docs/                      this documentation set
```

### Local-first guarantees

- All local security (lock/unlock, password, PIN, TOTP, Windows Hello,
  protection monitoring, profiles/rules, activity logs, lockouts, local
  notifications, recovery codes) runs entirely against local SQLite and local
  OS APIs. None of it calls the cloud.
- The desktop app never reads `DATABASE_URL` and contains no PostgreSQL
  client library. The Neon connection string exists only in the cloud backend
  process environment.
- Cloud sync is disabled until the user stores a server URL and signs in or
  registers a cloud account.
- The UI shows a small "Cloud offline - changes queued" indicator in the
  sidebar and a status badge on Settings > Cloud sync; neither blocks any
  local action.

### Pending sync queue (`sync_events` in local SQLite)

- Local changes that participate in sync (`security_event`, `protected_app`,
  `app_rule`, `account_settings`, `profile`) are written in the SAME SQLite
  transaction as the change, only when `cloud_enabled` is true.
- Each event has a UUID `event_id`, entity type/id, operation, JSON payload,
  `client_updated_at`, status (`pending` / `synced` / `conflict`), attempts,
  `next_attempt_at`, `last_attempt_at`, `last_error`, `server_sequence`,
  `synced_at`.
- No discard: the queue is never dropped, truncated, or auto-pruned. Events
  are marked `synced` only after the server explicitly acknowledges that exact
  `eventId` as `accepted` or `duplicate`.
- Failures keep the row pending, increment attempts, store the error, and set
  exponential backoff (base 30 s doubling to a 1 h cap, plus jitter).
- There are no continuous pings: a 30 s local timer only triggers a
  non-forced sync when signed in, enabled, queue not empty, and backoff has
  elapsed. A forced sync runs on explicit "Sync now", sign-in, or register.
- Sign-out disables sync and keeps the pending queue; local changes made while
  signed out are not queued until the next sign-in, which backfills existing
  `security_events` and `account_settings`.
- Pulled events from other devices are stored in a local inbox
  (`cloud_events_inbox`) for review only and are never auto-applied to local
  security configuration (fail-secure).
- Conflicts from the server are kept with status `conflict` and surfaced in
  the Cloud sync card; nothing is overwritten silently.

### Cloud wire protocol (camelCase both sides)

- `POST /v1/auth/register` and `/v1/auth/login`: `{email, password}` ->
  `{userId, email, accessToken, refreshToken, expiresInSeconds}`.
- `POST /v1/auth/refresh`: `{refreshToken}` -> `{accessToken, expiresInSeconds}`.
- `POST /v1/sync/push`: `{deviceId, events: [{eventId, entityType, entityId,
  operation, payload, clientUpdatedAt}]}` -> `{acks: [{eventId, status,
  serverSequence, conflict, serverUpdatedAt}]}`.
- `POST /v1/sync/pull`: `{deviceId, afterSequence, limit}` -> `{items:
  [...CloudPullItem], nextSequence, hasMore}`.

### Cloud backend (`cloud/`)

Separate Cargo workspace (not a member of the desktop workspace)
`nexlock-cloud`: axum 0.8 + sqlx 0.8 (runtime-tokio-rustls, postgres). Reads
`DATABASE_URL` and `CLOUD_TOKEN_SECRET` from the environment only. Runs the
migration in `cloud/migrations/0001_init.sql` on startup. Stateless
HMAC-SHA256 access/refresh tokens with domain separation. Argon2id (same work
factor as desktop) for the separate cloud account password. Push is idempotent
on `(user_id, event_id)`; an older `clientUpdatedAt` for the same entity is
flagged `conflict`. Pull is ordered by monotonic `server_sequence`. `/health`
reports database reachability (503 when Neon is unreachable). The database URL
is never logged.

### Frontend structure

- `src/lib/api.ts`: typed Tauri `invoke` wrappers for every command.
- `src/lib/types.ts`: camelCase DTOs.
- `src/lib/theme.ts`: applies theme/accent/reduce-motion to the document root.
- `src/components/`: `ui.tsx` (buttons, inputs, cards, dialogs, tabs,
  tooltips, code input, password strength, reauth dialog), `Sidebar.tsx`,
  `AppIcon.tsx`, `RecoveryCodes.tsx`, `MfaEnrollDialog.tsx`,
  `CloudSyncCard.tsx`.
- `src/screens/`: Onboarding (4 steps), Unlock, Dashboard, Applications
  (list/scan/add/details+rules), Protection (agent, profiles, guest mode,
  honest limitations), Authentication, GoogleMfa, ActivityLogs, Notifications,
  Settings (general, appearance, security, email/SMTP, cloud sync, about),
  Recovery (5 steps), LockPrompt (420x380).
- `src/App.tsx`: window routing (lock-prompt vs main), bootstrap, deep links,
  events (`deep-link`, `cloud-sync`), session expiry, theme, toasts.

### Honest limitations confirmed in this build

- Intruder webcam capture is NOT implemented; `intruder_captures` returns an
  empty list and the Settings UI says so. No camera access is performed.
- The agent is user-mode; elevated processes need the optional Task Scheduler
  elevated task (requires administrator approval).
- Cloud email verification/MFA-metadata endpoints are not exposed by the cloud
  backend yet (tables exist; desktop handles verification/recovery locally).
