# NEXLOCK - Development Progress

Last updated: 2026-12-21
Current phase: **Phase 4 complete** - awaiting approval to begin Phase 5 (Authentication)

## Phase status

| Phase | Title | Status |
| ----- | ----- | ------ |
| 1 | Requirements analysis | Complete - see `docs/ARCHITECTURE.md`, `docs/SECURITY.md` |
| 2 | UI/UX design | Complete - see `docs/UI_UX.md` |
| 3 | Rust / Tauri architecture | Complete - see `docs/ARCHITECTURE.md` |
| 4 | SQLite database and migrations | Complete (design) - see `docs/DATABASE.md` |
| 5 | Authentication (password, PIN, Windows Hello, sessions) | Pending |
| 6 | Google Authenticator MFA (TOTP, QR, recovery codes) | Pending |
| 7 | Email verification + secure password recovery | Pending |
| 8 | Windows application discovery | Pending |
| 9 | Real application protection (agent, IPC, lock prompt) | Pending |
| 10 | Monitoring, security events, activity logs | Pending |
| 11 | Advanced features (profiles, schedules, guest mode, intruder detection, ...) | Pending |
| 12 | Testing, audit, packaging | Pending |

## Environment baseline

- Windows 11 Pro 25H2, user account, no admin assumed for normal operation.
- Rust 1.100.1 (`stable-x86_64-pc-windows-gnu`), cargo 1.100.1.
- WebView2 Runtime 159.0.4402.72 present.
- Node.js / npm: **not installed yet** (required for Vite + React). Plan: install Node LTS.
- MSVC build tools: not present. Plan: try GNU toolchain first; if Tauri resource
  embedding fails, install VS Build Tools and switch to `stable-x86_64-pc-windows-msvc`.
- Tauri CLI: not installed yet (will be added as npm dev dependency `@tauri-apps/cli`).
- crates.io and registry.npmjs.org reachable.

## Completed in this planning pass

- [x] Requirement analysis: local-first single-user account, email verification,
      Google Authenticator TOTP, PIN, Windows Hello, recovery, app locking.
- [x] Security architecture: DPAPI-wrapped data key + AES-256-GCM for secrets,
      Argon2id for password/PIN, hashed tokens, rate limits, replay protection.
- [x] Protection architecture: separate user-mode agent process, named-pipe IPC,
      Tauri lock-prompt window, explicit OS-level enforcement evaluation.
- [x] UI/UX specification: 8 pages + auth/onboarding/recovery/lock-prompt screens,
      light/dark palette, sidebar, components, states.
- [x] Database design: 17 tables, indexes, migrations strategy, encryption map.
- [x] Development roadmap (Phases 5-12) and test plan.

## Pending features

Everything in Phases 5-12. Nothing below is implemented yet; no UI or backend
code has been generated.

## Known issues / open risks

- Tauri 2 on the GNU toolchain may fail to embed Windows resources (needs
  `windres`/`rc`); fallback is installing MSVC Build Tools (admin/UAC) and
  switching toolchains. To be resolved at the start of Phase 5.
- Windows Hello requires a configured PIN/biometric/security key; on machines
  without one the UI must fall back to password/PIN gracefully.
- Webcam capture for intruder detection needs a camera and explicit opt-in; it
  is optional and scheduled late (Phase 11).
- Real SMTP delivery depends on the Gmail app password staying valid. Gmail
  requires the From address to equal the authenticated account.

## Security limitations (honest scope)

- NEXLOCK's app protection is **user-mode**. It does not claim tamper-proof
  protection against local administrators, malware, Safe Mode, boot media, or
  anyone who can kill processes / edit the local database.
- A non-elevated agent cannot terminate elevated ("Run as administrator")
  processes. Optional elevated-agent mode (Task Scheduler, requires admin once)
  extends coverage to elevated apps but is still not a security boundary.
- Windows AppLocker is not available on Windows 11 Pro (Enterprise/Education
  only). WDAC / App Control for Business is policy-based allow/deny requiring
  administrator deployment and cannot prompt for a password per launch, so it
  is documented as unsuitable and not used.
- Store/UWP apps without a normal .exe path are not covered.
- Relaunched apps lose their original command-line arguments.
- Email verification and recovery require internet access; TOTP and unlocking
  work fully offline.
- The Gmail app password shared in chat will be stored DPAPI-encrypted locally
  and never placed in frontend code, logs, or source files. It was disclosed in
  chat and should be rotated after development if that is a concern.

## Testing results

| Area | Result |
| ---- | ------ |
| Planning docs | Written, not yet reviewed by user |
| Unit / integration / Windows tests | Not started (Phase 5+) |
| Frontend build / typecheck | Not started |
