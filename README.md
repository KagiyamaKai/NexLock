<div align="center">
  <img src="src-tauri/icons/128x128@2x.png" alt="NEXLOCK Logo" width="104" height="104" />
  <h1>NEXLOCK</h1>
  <p><strong>Local-first Windows 11 desktop application locker</strong></p>
  <p>
    <a href="https://ko-fi.com/kagiyama">
      <img src="https://img.shields.io/badge/Support%20on%20Ko--fi-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white" alt="Support on Ko-fi" />
    </a>
    <a href="https://github.com/KagiyamaKai/NexLock/releases/tag/v0.1.0">
      <img src="https://img.shields.io/badge/Release-v0.1.0-2563EB?style=for-the-badge" alt="Latest release v0.1.0" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge" alt="License: MIT" />
    </a>
  </p>
  <p>
    <a href="https://ko-fi.com/kagiyama">Support development on Ko-fi</a> ·
    <a href="https://github.com/KagiyamaKai/NexLock/releases/tag/v0.1.0">Download Windows x64 Installer</a> ·
    <a href="#screenshots">View UI</a>
  </p>
</div>

<br />

**NEXLOCK** is a local-first Windows 11 desktop app that password-protects
selected applications. When someone tries to open a protected program, a
background agent closes it and asks for your master password, PIN, Windows
Hello, or (optionally) a Google Authenticator code before reopening it.

Built with **Rust + Tauri 2**, **React + TypeScript + Tailwind CSS v4**, local
**SQLite**, **Argon2id**, **AES-256-GCM + Windows DPAPI**, **TOTP (RFC 6238)**,
and optional **Neon PostgreSQL** cloud sync through a separate Rust backend.
The interface follows a minimalist Windows 11 design (light/dark/system theme,
no emojis, Lucide icons only).

> NEXLOCK is a user-mode application lock. It is an honest convenience and
> deterrence layer for a shared Windows PC, **not** a security boundary against
> administrators, malware, Safe Mode, or boot media. See
> [Security model and honest limitations](#security-model-and-honest-limitations).

---

## Table of contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Memory footprint](#memory-footprint)
- [Offline-first design](#offline-first-design)
- [Screens](#screens)
- [Repository layout](#repository-layout)
- [Getting started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Build the frontend and desktop app](#build-the-frontend-and-desktop-app)
  - [Run the app](#run-the-app)
  - [Optional: windows with spaces in the path (GNU toolchain)](#optional-windows-with-spaces-in-the-path-gnu-toolchain)
- [Optional cloud sync backend (Neon)](#optional-cloud-sync-backend-neon)
- [Configuration and secrets](#configuration-and-secrets)
  - [Email (SMTP)](#email-smtp)
  - [Cloud sync](#cloud-sync)
- [Testing](#testing)
- [Security model and honest limitations](#security-model-and-honest-limitations)
- [Documentation](#documentation)
- [License](#license)

---

## Screenshots

<div align="center">
  <img src="docs/images/ui-dashboard.png" alt="NEXLOCK Dashboard" width="900" />
  <p><em>Dashboard — protection status, authentication methods, and live activity feed</em></p>
</div>

| Applications & Per-App Rules | Background Agent & `NEXLOCKGuard` Service |
| :---: | :---: |
| <img src="docs/images/ui-applications.png" alt="NEXLOCK Applications" width="460" /> | <img src="docs/images/ui-protection.png" alt="NEXLOCK Protection" width="460" /> |

| Google Authenticator MFA & Recovery Codes | Security, Lockout & Intruder Capture Settings |
| :---: | :---: |
| <img src="docs/images/ui-mfa.png" alt="NEXLOCK Google MFA" width="460" /> | <img src="docs/images/ui-settings.png" alt="NEXLOCK Settings" width="460" /> |

| Unlock Screen | Compact 420×380 App Lock Prompt |
| :---: | :---: |
| <img src="docs/images/ui-unlock.png" alt="NEXLOCK Unlock Screen" width="520" /> | <img src="docs/images/ui-lock-prompt.png" alt="NEXLOCK App Lock Prompt" width="320" /> |

---

## Features

### Account and authentication

- Single local account per Windows user. Master password hashed with
  **Argon2id** (PHC string, never stored or sent in plaintext).
- **PIN** (4-12 digits, salted hash) for quick unlock.
- **Windows Hello** (Windows Hello PIN, fingerprint, or face) via WinRT.
- **Google Authenticator / any TOTP app** (RFC 6238, HMAC-SHA1, 30 s period,
  6 digits, ±1 step, strict replay protection). QR code rendered by Rust;
  verification works fully offline.
- **10 single-use recovery codes** (`XXXX-XXXX-XXXX`), stored only as salted
  hashes, shown exactly once.
- **Email verification** and **secure password recovery** by email code or
  deep link: email code -> current TOTP or a recovery code -> new password ->
  all sessions revoked. Using a recovery code never disables MFA.
- **Verify email** directly from **Authentication > Registered email** (with
  a post-verification prompt to enable Google Authenticator MFA) or during
  onboarding.
- **Change registered email** with re-authentication, TOTP, and verification
  of the new address.
- Per-action re-authentication matrix for sensitive operations (disabling
  MFA, replacing the authenticator, regenerating recovery codes, removing the
  PIN, changing protection rules, pausing protection, ...). Only enabled
  methods are offered in re-authentication dialogs, and initial MFA setup
  requires your master password.
- Mandatory verification gates for **tray Quit** (`quit-auth`, even while the
  dashboard is unlocked) and **uninstalling** (`--uninstall-auth`): primary
  credential plus Google Authenticator (or recovery code) when MFA is enabled.
- Lockout with real-time countdown and remaining attempts; reset an active
  lockout offline using Google Authenticator, a single-use recovery code, or
  Windows Hello; session timeout, session list and revoke; password/PIN inputs
  retain focus after wrong attempts.
- Email verification/recovery deep links (`nexlock://...`) with manual code
  entry as fallback.

### Application protection

- Discover installed applications by scanning the Start Menu, desktop
  shortcuts, and installed-programs registry entries, or add any `.exe`
  manually.
- Extracts real application icons from executables (PNG cache in the local
  data directory).
- Protected apps are matched by **full canonical executable path** (never by
  name alone); unmatched processes are never terminated.
- Background **agent** (`nexlock-agent.exe`) polls running processes with
  Toolhelp32 (~100 ms), terminates all PIDs of a locked app on launch (even
  while a prompt is pending or during lockout), and asks the desktop shell to
  show a compact 420x380 **lock prompt**. The agent verifies credentials itself
  over a local named pipe (`nexlock-agent-v1`).
- Relaunches the application after successful authentication and keeps all of
  its processes (including multi-process browsers like Brave/Chrome) unlocked
  until all windows exit, the lock-after-inactivity/timeout rule fires,
  Windows locks (`Win+L`) or resumes from sleep, **`Ctrl+Alt+L`** is pressed,
  or "Lock all" is used.
- Enforces per-app rules in the agent: **schedules** (weekdays + `HH:MM`
  windows including overnight), `require_auth_on_launch`, inactivity/timeout
  relock, and periodic **SHA-256 tamper verification** (`path_verified`).
- Global **`Ctrl+Alt+L`** hotkey (works even with the UI closed to tray) to
  lock all protected applications immediately.
- **Profiles** (Default, Work, Guest) with separate rule sets, per-app rules
  (require auth on launch / after Windows startup, lock after inactivity,
  lock after timeout, schedule, note), and a Guest mode.
- Closing the main window with **Minimize to tray** enabled destroys the
  WebView2 instance (releasing ~350 MB RAM) and recreates it on demand from
  the tray icon.
- Optional **start agent with Windows** (HKCU Run), optional **elevated
  agent task** (Task Scheduler, requires administrator approval) to cover
  elevated applications, optional **Windows Guard Service** (`NEXLOCKGuard`,
  `nexlock-service.exe`, Session 0 `LocalSystem` auto-recovery with **Verify &
  start** diagnostics), mutual 200 ms PID watchdog (`NEXLOCK.exe` <->
  `nexlock-agent.exe`), and opt-in **Tamper Guard** for `Taskmgr.exe`.
- **Intruder webcam capture** (opt-in) via Windows Media Foundation: on
  reaching the failed-unlock threshold (default: 5), NEXLOCK briefly raises
  internal display brightness and flashes a pure-white topmost overlay for a
  fast snapshot, encrypts it in your local vault with configurable retention,
  and emails the JPEG snapshot directly via your configured SMTP server (with
  a **Test email alert** button in **Settings > Security**).
- Dashboard with 0–100% **Security checklist**, summary tiles, recent
  security events, **Lock All Applications**, and **GitHub** / **Support on
  Ko-fi** links in the topbar. Subtle sidebar warning dots highlight
  unconfigured SMTP or MFA.
- Activity log with search/filters/pagination and CSV/JSON export, in-app
  notifications, and email delivery log.

### Optional cloud sync

- Optional cloud account (separate from your local NEXLOCK master password)
  to back up and sync non-secret activity/configuration events across devices.
- Implemented as a **pending queue** in local SQLite; nothing is lost when the
  cloud is unreachable. See [Offline-first design](#offline-first-design).
- Cloud backend (`cloud/`) is a separate Rust service in front of **Neon
  PostgreSQL**. The desktop app never holds database credentials.

---

## Offline-first design

All local security works **without any network connection**:

| Capability | Works offline? |
| --- | --- |
| Lock / unlock screen, master password, PIN, Windows Hello | Yes |
| Google Authenticator TOTP codes, recovery codes | Yes |
| Application monitoring, lock prompt, rules, profiles, Guest mode | Yes |
| Activity logs, notifications, lockouts, session timeouts | Yes |
| Email verification / password recovery / alert emails | Needs SMTP + network |
| Cloud sync, cloud sign-in | Optional; never required |

When cloud sync is enabled:

- Every sync-relevant local change is appended to the local `sync_events`
  queue **in the same SQLite transaction** as the change itself.
- Each event has a UUID `event_id`; the queue is durable and **never
  discarded**. Rows are marked `synced` only after the server explicitly
  acknowledges that exact event (`accepted` or `duplicate`).
- Failures keep the row pending with **exponential backoff** (30 s base,
  doubling, 1 h cap, plus jitter). There are no continuous pings: a 30 s local
  timer only syncs when signed in, enabled, the queue is non-empty, and
  backoff has elapsed.
- Conflicts (an older event for an entity that already has a newer one on the
  server) are flagged and kept as `conflict`, never silently overwritten.
- Events pulled from other devices are stored in a local inbox for review and
  are **never auto-applied** to local security configuration.
- Signing out disables sync and keeps the pending queue.
- A small **"Cloud offline - changes queued"** indicator appears in the
  sidebar only while signed in and unreachable. It never blocks local use.

---

## Memory footprint

Measured on the Windows 11 release build (`NEXLOCK.exe` ~7.1 MB, `nexlock-agent.exe` ~2.9 MB):

| State | Processes | Working Set (RAM) | Private (Commit) |
| --- | --- | ---: | ---: |
| **Agent standalone** (`nexlock-agent.exe` only) | 1 | **10.4 MB** | **2.1 MB** |
| **Idle in tray** (`NEXLOCK.exe` + `nexlock-agent.exe`, WebView2 destroyed on close) | 2 (`0` WebView2) | **47.3 MB** | **10.5 MB** |
| **UI window open** (`NEXLOCK.exe` + `nexlock-agent.exe` + 6 WebView2 helpers) | 8 | **399.9 MB** | **190.0 MB** |

Breakdown while idle in the tray: `NEXLOCK.exe` uses ~35.1 MB Working Set (~7.4 MB private), and `nexlock-agent.exe` uses ~12.2 MB Working Set (~3.1 MB private). Working Set double-counts shared Windows/Chromium DLL pages across WebView2 helper processes, so actual private memory while the UI is open is ~190 MB. Closing the window with **Minimize to tray** enabled destroys the WebView2 instance and releases ~352.6 MB Working Set (~179.5 MB private) until you reopen the window from the tray icon.

---

## Screens

- **Onboarding** (5 steps): optional email (SMTP) setup first (with provider
  presets, self-test email, and **Skip for now** with reminders), create
  account, verify email, **set up protection & security** (shown whether
  verified or not: autostart, elevated task, Guard Service, admin mode,
  intruder capture toggle, Google MFA, PIN, Windows Hello), done.
- **Unlock**: password / PIN / Windows Hello, optional TOTP requirement.
- **Dashboard**: 0–100% security checklist, protection status, summary tiles,
  recent security events, Lock All Applications, and GitHub / Ko-fi topbar
  links.
- **Applications**: list, search/filter, add `.exe`, scan installed apps,
  details and protection rules.
- **Protection**: agent status and controls, autostart, elevated task,
  **Windows Guard Service** (`NEXLOCKGuard`) install / **Verify & start**
  diagnostics / remove, administrator mode, profiles, Guest mode, timed and
  scheduled rules, honest explanation of how protection works.
- **Authentication**: master password, PIN, Windows Hello, recovery codes
  link, registered email with **Verify email** / **Set up SMTP** and
  change-email flow, active sessions.
- **Google MFA**: authenticator status, enrollment wizard (QR + manual key),
  recovery codes and history, replace/disable, MFA activity.
- **Activity Logs**: filters (search, event type, severity, date range),
  expandable metadata, pagination, CSV/JSON export.
- **Notifications**: in-app list with unread badge and mark-all-read,
  notification preferences, email delivery log.
- **Settings**: General, Appearance (theme, accent color, sidebar, reduced
  motion), Security (including intruder capture & **Test email alert**),
  Email & SMTP (with provider presets), Cloud sync, Notifications link, About.
- **Recovery** ("Forgot password?"): 5-step flow with email code, TOTP or
  recovery code, new password, done.
- **Lock prompt** (420x380): app icon, method tabs, credential (+ TOTP when
  required), remaining attempts / lockout countdown.
- **Quit auth** & **Uninstall auth**: dedicated topmost verification windows
  protecting tray exit and app uninstallation.

---

## Repository layout

```
NEXLOCK/
├── crates/nexlock-core/     Core library: crypto vault, SQLite + migrations,
│                            repositories, email, Windows APIs, agent IPC, services
│                            (auth, account, MFA, verification, recovery,
│                            protection, monitoring, notification, email, cloud sync)
│   ├── tests/               security_flows, offline_sync (mock cloud), cloud_live
│   └── examples/            nexlock_setup (local maintenance/SMTP seeding helper)
├── agent/                   nexlock-agent.exe - background protection agent
├── service/                 nexlock-service.exe - NEXLOCKGuard Windows Service
├── src-tauri/               NEXLOCK.exe - Tauri 2 shell (commands, tray,
│                            single instance, deep links, lock/quit/uninstall
│                            auth windows)
├── src/                     React + TypeScript + Vite + Tailwind v4 frontend
│   ├── components/          UI kit, Sidebar, AppIcon, RecoveryCodes,
│   │                        MfaEnrollDialog, CloudSyncCard
│   ├── lib/                 typed Tauri API wrappers, DTOs, utils, theme,
│   │                        smtpPresets, useReauth
│   └── screens/             14 screens (Onboarding, Unlock, Dashboard, ...,
│                            LockPrompt, QuitAuth, UninstallAuth)
├── cloud/                   Separate crate: optional axum + sqlx cloud backend
│   ├── migrations/          Neon PostgreSQL schema (8 tables)
│   ├── src/                 auth, sync, tokens, error, main
│   ├── .env.example         Environment template (no real secrets)
│   └── README.md            Backend API and deployment notes
├── docs/                    ARCHITECTURE, UI_UX, DATABASE, SECURITY
├── vault/                   Obsidian vault (linked notes; open as vault)
├── tools/                   windres shim for GNU builds in paths with spaces
├── DEVELOPMENT_PROGRESS.md  Phase status, known issues, test results
└── package.json / Cargo.toml / vite.config.ts / tsconfig.json
```

Runtime data lives in `%LOCALAPPDATA%\NEXLOCK\` (`nexlock.db`, `key.bin`
DPAPI-wrapped data key, icon cache). Set `NEXLOCK_DATA_DIR` to override the
location for testing.

---

## Getting started

### Prerequisites

- Windows 11 (Windows 10 should work as well).
- [Rust](https://rustup.rs/) stable (tested with 1.100.1). Either the MSVC or
  GNU toolchain works; MSVC does not need the windres shim described below.
- [Node.js](https://nodejs.org/) 20+ with npm (tested with Node 26).
- WebView2 Runtime (preinstalled on Windows 11).
- Tauri CLI is included as an npm dev dependency (`@tauri-apps/cli`).

### Build the frontend and desktop app

```powershell
# 1. Install frontend dependencies
npm install

# 2. Type-check and build the React UI into dist/
npm run build

# 3. Build the background agent and watchdog service in release mode
cargo build --release -p nexlock-agent -p nexlock-service

# 4. Build the Tauri app & NSIS installer (bundles NEXLOCK.exe, nexlock-agent.exe,
#    and nexlock-service.exe, and runs `npm run build` automatically)
npx tauri build
# Output: target\release\bundle\nsis\NEXLOCK_0.1.0_x64-setup.exe (~3.3 MB)
```

Build outputs:

- `target\release\NEXLOCK.exe`
- `target\release\nexlock-agent.exe`
- `target\release\nexlock-service.exe`
- `target\release\bundle\nsis\NEXLOCK_0.1.0_x64-setup.exe`

Keep `NEXLOCK.exe`, `nexlock-agent.exe`, and `nexlock-service.exe` in the
**same directory**; the shell launches the sidecars from its own folder
(override the agent path with `NEXLOCK_AGENT_EXE`).

### Run the app

```powershell
.\target\release\NEXLOCK.exe
```

On first run you get the onboarding flow: create an account, verify your
email (requires SMTP to be configured, see below), then optionally set up a
PIN, Google Authenticator with recovery codes, and Windows Hello. After
unlocking, add applications to protect on the **Applications** page.

`NEXLOCK.exe --lock-prompt <app_id> --request-id <id>` opens the compact lock
prompt window; the agent uses this automatically when a protected app is
launched.

### Optional: windows with spaces in the path (GNU toolchain)

Tauri's build script invokes `windres`, and the GNU `windres` shipped with
MinGW fails when the project path contains spaces. The reproducible fix in
this repo is a tiny shim:

```powershell
# Compile tools/windres_shim.rs to tools/bin/windres.exe (gitignored):
rustc tools/windres_shim.rs -O -o tools/bin/windres.exe
# Prepend tools\bin to PATH and point NEXLOCK_REAL_WINDRES to your real MinGW windres.exe:
$env:PATH = "$PWD\tools\bin;$env:PATH"
$env:NEXLOCK_REAL_WINDRES = (Get-Command windres.exe -All | Where-Object { $_.Source -notlike "*tools\bin*" } | Select-Object -First 1 -ExpandProperty Source)
```

The shim also skips itself when searching `PATH` so it will never recurse on
WinGet MinGW installs. If you use the MSVC toolchain or build from a path
without spaces, you do not need the shim.

---

## Optional cloud sync backend (Neon)

NEXLOCK works completely without this. If you want cloud backup and
cross-device event sync:

1. Create a PostgreSQL database (for example a [Neon](https://neon.tech/)
   project). The backend runs its migration automatically on first start.
2. Configure environment variables in your shell or hosting secret manager
   (never commit them):

   ```powershell
   $env:DATABASE_URL = "postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=require"
   $env:CLOUD_TOKEN_SECRET = "<random string of at least 32 characters>"
   # Optional: CLOUD_BIND_ADDR=127.0.0.1:8787
   ```

3. Build and run the backend:

   ```powershell
   cd cloud
   cargo run --release
   # nexlock-cloud listening on http://127.0.0.1:8787 (health: /health)
   ```

4. In NEXLOCK open **Settings > Cloud sync**, enter the server URL
   (`http://127.0.0.1:8787` locally, or your `https://...` deployment), save
   it, and create or sign in to a cloud account.

The cloud backend stores only the cloud account email, an Argon2id hash of
the *cloud* password, and the synced non-secret event stream. Master
passwords, PINs, TOTP secrets, recovery codes, and SMTP credentials never
leave your computer. For details, the wire protocol, and deployment notes see
[`cloud/README.md`](cloud/README.md).

---

## Configuration and secrets

No credentials or keys are hardcoded anywhere in this repository. Do not
commit `.env` files, real connection strings, or SMTP passwords.

### Local `.env` files

For development you can keep local secrets in `NEXLOCK/.env` and/or
`cloud/.env`; both are gitignored (`.gitignore` excludes `.env` and `.env.*`,
with `.env.example` allowed). The cloud backend and the
`nexlock_setup` example load `.env` automatically from the working directory, a
parent directory, or the project ancestors of the executable. Real process
environment variables always take precedence over `.env` values.

A single `NEXLOCK/.env` can hold everything:

```dotenv
DATABASE_URL="postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=require"
CLOUD_TOKEN_SECRET=<at least 32 random characters>
CLOUD_BIND_ADDR=127.0.0.1:8787
NEXLOCK_SMTP_HOST=smtp.gmail.com
NEXLOCK_SMTP_PORT=465
NEXLOCK_SMTP_TLS=tls
NEXLOCK_SMTP_USERNAME=you@gmail.com
NEXLOCK_SMTP_PASSWORD=<provider app password>
NEXLOCK_SMTP_FROM=you@gmail.com
NEXLOCK_SMTP_SENDER_NAME=NEXLOCK
```

Vite only exposes `VITE_`-prefixed variables to the browser, so none of these
values reach the React bundle. Never commit a real `.env`.

### Email (SMTP)

Email is optional. Verification codes, password recovery, and alert emails
need a working SMTP server. You can configure it:

- during **Onboarding** (Step 1: Email & SMTP — includes one-click presets for
  Gmail, Outlook/Hotmail, Yahoo, and Brevo, self-test email, and **Skip for
  now** with dashboard/unlock reminders),
- in the app under **Settings > Email & SMTP** (write-only password; stored
  encrypted with AES-256-GCM using a key protected by Windows DPAPI), or
- with environment variables (used as a fallback, e.g. for development):

  | Variable | Purpose |
  | --- | --- |
  | `NEXLOCK_SMTP_HOST` | e.g. `smtp.gmail.com` |
  | `NEXLOCK_SMTP_PORT` | `465` (implicit TLS) or `587` (STARTTLS) |
  | `NEXLOCK_SMTP_TLS` | `tls` or `starttls` |
  | `NEXLOCK_SMTP_USERNAME` | SMTP account username |
  | `NEXLOCK_SMTP_PASSWORD` | SMTP password or provider app password |
  | `NEXLOCK_SMTP_FROM` / `NEXLOCK_SMTP_SENDER_EMAIL` | sender address (must be allowed by the provider) |
  | `NEXLOCK_SMTP_SENDER_NAME` | display name (default `NEXLOCK`) |

For automation there is a local helper that seeds the encrypted settings from
environment variables without printing them:

```powershell
cargo run -p nexlock-core --example nexlock_setup -- seed-smtp
cargo run -p nexlock-core --example nexlock_setup -- smtp-status
cargo run -p nexlock-core --example nexlock_setup -- test-email
```

Use an app-specific password for Gmail and rotate it if it was ever shared.

### Cloud sync

- `NEXLOCK_CLOUD_URL` (desktop, optional): default cloud backend URL when no
  server URL is saved in Settings.
- Desktop runtime data: `NEXLOCK_DATA_DIR` overrides `%LOCALAPPDATA%\NEXLOCK`.
- Cloud backend: `DATABASE_URL`, `CLOUD_TOKEN_SECRET`, optionally
  `CLOUD_BIND_ADDR`, `CLOUD_ACCESS_TTL_SECONDS`, `CLOUD_REFRESH_TTL_SECONDS`.
  See `cloud/.env.example`.

Security-sensitive operations (vault, hashing, encryption, verification,
queueing) live in Rust. The React frontend never stores secrets in
`localStorage`; the UI session token exists only in the Tauri backend's memory.

---

## Testing

```powershell
# Core library tests: unit tests, security flows, offline/sync tests
cargo test -p nexlock-core

# Frontend type-check + production build
npm run build

# Cloud backend unit tests (no database needed)
cd cloud
cargo test

# Optional: HTTP contract smoke test against a running cloud backend (Node 18+)
node cloud/scripts/smoke_test.mjs http://127.0.0.1:8787

# Optional live integration test against a running cloud backend
$env:NEXLOCK_TEST_CLOUD_URL = "http://127.0.0.1:8787"
cargo test -p nexlock-core --test cloud_live -- --nocapture

# Remove throwaway test accounts created by the two live tests above
cd cloud
cargo run --release --example prune_test_users
```

`NEXLOCK_TEST_CLOUD_URL` is optional: without it, `cloud_live` prints a skip
message and passes without touching the network.

What the core tests cover:

- `tests/security_flows.rs` - registration and email verification, login and
  lockout, lockout reset via TOTP/recovery code, PIN, MFA
  enrollment/verification/replay/disable/replace, recovery via TOTP or recovery
  code, email change, re-authentication rules, sessions.
- `tests/offline_sync.rs` - an in-process mock cloud HTTP server verifying:
  queueing only when enabled, UUID event ids, nothing discarded during
  simulated outages, exponential backoff, synced only after explicit acks,
  duplicate and conflict handling, inbox never auto-applied, sign-out keeps
  the queue, and local security works while the cloud is unreachable.
- `tests/cloud_live.rs` - optional end-to-end run against the real cloud
  backend: register, push, pull on a second device, conflict flag, isolation
  between accounts, sign-out retention.

See [`DEVELOPMENT_PROGRESS.md`](DEVELOPMENT_PROGRESS.md) for the current test
results and pending verification items.

---

## Security model and honest limitations

- **User-mode protection.** The standard agent runs at the same privilege
  level as your Windows user. It can only stop processes started by the same
  user at the same integrity level. Elevated apps, processes of other users,
  Safe Mode, another OS, or anyone who can stop the agent or edit local files
  from an administrator account are outside its control.
- **Optional elevated task.** Installing the agent as an elevated Task
  Scheduler logon task (requires administrator approval via UAC) extends
  coverage to elevated apps. It is still not a security boundary.
- **Matching by full path.** Only processes whose canonical executable path
  matches a protected application are ever terminated. Name-only matches are
  never acted upon.
- **Failures are logged, not hidden.** Failed attempts to terminate an
  elevated process are recorded as suspicious activity (throttled).
- **Store/UWP apps** without a normal `.exe` path are not covered.
- **Relaunched apps** lose their original command-line arguments.
- **Intruder webcam capture** is opt-in (off by default) and requires a
  Windows camera. Captured snapshots are stored encrypted in your local data
  folder and are only sent externally if you configure your own SMTP server
  (sent directly to your registered address on failed unlock alerts).
  Hardware display brightness boosting uses `\\.\LCD` on internal laptop
  panels and gracefully falls back to the white-screen flash overlay on
  external desktop monitors.
- **TOTP** verification is completely offline. Keep your phone's clock
  accurate.
- **Email** delivery depends on your SMTP provider. Local unlocking and
  protection never require email or the internet.
- **Cloud sync** is optional and never a single point of failure; the cloud is
  never consulted to decide whether to lock or unlock. The cloud backend does
  not have server-side token revocation or rate limiting yet (documented in
  `cloud/README.md`).
- **No warranty.** NEXLOCK is provided as-is. Pair it with Windows account
  security and disk encryption for real protection.

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - requirements, runtime
  processes, agent loop, IPC, Tauri backend, frontend, as-built addendum.
- [`docs/SECURITY.md`](docs/SECURITY.md) - protected assets, trust boundaries,
  authentication matrix, cryptography, rate limiting, cloud trust boundary.
- [`docs/DATABASE.md`](docs/DATABASE.md) - local SQLite schema (M001 + M002
  cloud sync) and Neon PostgreSQL schema.
- [`docs/UI_UX.md`](docs/UI_UX.md) - visual identity, screen specifications,
  components, accessibility.
- [`cloud/README.md`](cloud/README.md) - cloud backend API, sync semantics,
  deployment, limitations.
- [`DEVELOPMENT_PROGRESS.md`](DEVELOPMENT_PROGRESS.md) - completed work,
  pending items, known issues, test results.
- [`vault/`](vault/README.md) - an Obsidian vault with linked notes covering
  the same topics (open the folder as a vault in Obsidian, start at
  `00 Home.md`).
- [`docs/HANDOFF_PROMPT.md`](docs/HANDOFF_PROMPT.md) - self-contained prompt for
  handing the remaining verification/packaging work to another AI assistant
  (contains no credentials).

---

## Support

- **Source & releases:** [github.com/KagiyamaKai/NexLock](https://github.com/KagiyamaKai/NexLock)
- **Support development:** [Support me on Ko-fi](https://ko-fi.com/kagiyama)

---

## License

Licensed under the [MIT License](LICENSE).
