---
title: Features
tags:
  - nexlock
  - product
---

# Features

Part of [[00 Home]].

## Account and authentication

- One local account per Windows user. Master password hashed with **Argon2id**
  (PHC string; never stored or transmitted in plaintext).
- **PIN** (4-12 digits) stored as a salted Argon2id hash.
- **Windows Hello** verification (PIN, fingerprint, or face) via WinRT.
- **Google Authenticator / TOTP** (RFC 6238, HMAC-SHA1, 30 s, 6 digits, ±1 step,
  strict replay counter). QR SVG generated in Rust. Works fully offline.
- **10 single-use recovery codes** (`XXXX-XXXX-XXXX`) stored as salted SHA-256
  hashes and shown only once.
- **Email verification**, **change email**, and **password recovery** via email
  code or deep link.
- Re-authentication requirements for sensitive actions - see
  [[Authentication Matrix]].
- Lockout on repeated failures, session timeout, session list/revoke.

## Application protection

- Scan Start Menu, desktop shortcuts, and installed-program registry entries,
  or add any `.exe` manually.
- Extracts real icons from executables.
- Exact canonical path matching; unmatched processes are never touched.
- Background agent terminates a protected app on launch and shows a lock prompt.
- Reopens the app after authentication; optional inactivity / timeout /
  schedule rules; "Lock all".
- Profiles (Default, Work, Guest) and Guest mode.
- Optional autostart with Windows and optional elevated agent task.

## Visibility

- Dashboard summary, security events, activity log with filters and CSV/JSON
  export, in-app notifications, notification preferences, email delivery log.

## Optional cloud

- Cloud account (separate password), event sync, conflict flags, inbox of
  events from other devices. See [[Offline-First Design]] and [[Cloud Backend]].

## Not implemented (honest)

- Intruder webcam capture. The Settings UI shows it disabled with an
  explanation; no camera access happens.
- Cloud-side email verification / MFA metadata / password reset endpoints
  (tables exist in the cloud schema; flows run locally).

Related: [[Screens]] · [[Security Model]] · [[Threat Model & Limitations]]
