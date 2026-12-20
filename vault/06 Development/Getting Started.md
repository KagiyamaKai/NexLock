---
title: Getting Started
tags:
  - nexlock
  - development
---

# Getting Started

Part of [[00 Home]]. Also see the repository `README.md`.

## Prerequisites

- Windows 11 (Windows 10 likely works).
- Rust stable (tested with 1.100.1; MSVC or GNU toolchain).
- Node.js 20+ and npm (tested with Node 26).
- WebView2 Runtime (preinstalled on Windows 11).

## Build and run

```powershell
# Frontend
npm install
npm run build

# Desktop (agent + standalone Tauri shell with embedded UI)
cargo build --release -p nexlock -p nexlock-agent --features nexlock/custom-protocol
# debug (embedded UI): cargo build -p nexlock -p nexlock-agent --features nexlock/custom-protocol

# Run
.\target\release\NEXLOCK.exe
```

Keep `NEXLOCK.exe` and `nexlock-agent.exe` in the same folder.

## First-run flow

1. Onboarding: create account (email + master password >= 10 chars, not a
   common word), verify email.
2. Optional: set PIN, enroll Google Authenticator (QR + 6-digit confirm,
   save recovery codes), enable Windows Hello.
3. Unlock -> Dashboard -> Applications -> add `.exe` or Scan installed apps.
4. Launch a protected app -> agent closes it -> lock prompt -> authenticate ->
   app reopens.

## Email setup

Either **Settings > Email & SMTP** inside the app (password is write-only and
encrypted), or environment variables for development, or the helper:

```powershell
cargo run -p nexlock-core --example nexlock_setup -- seed-smtp
cargo run -p nexlock-core --example nexlock_setup -- test-email
```

Gmail preset: `smtp.gmail.com:465`, implicit TLS, username = sender email,
password = app password. See [[Secrets Handling]].

## Cloud sync setup (optional)

1. Start the backend with `DATABASE_URL` and `CLOUD_TOKEN_SECRET` in its
   environment (see [[Cloud Backend]]).
2. In **Settings > Cloud sync**, enter the server URL (e.g.
   `http://127.0.0.1:8787`), save, then create or sign in to a cloud account.
3. Click **Sync now** or wait for the 30 s timer.

## Local data

`%LOCALAPPDATA%\NEXLOCK\` (override with `NEXLOCK_DATA_DIR`):
`nexlock.db`, `key.bin`, `icons\`.

Related: [[Build Notes]] · [[Testing]] · [[Runtime Processes]]
