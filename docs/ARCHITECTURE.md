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
