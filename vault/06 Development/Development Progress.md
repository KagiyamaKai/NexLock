---
title: Development Progress
tags:
  - nexlock
  - development
  - meta
---

# Development Progress

Part of [[00 Home]]. Canonical file: `DEVELOPMENT_PROGRESS.md` (update that
file when things change, then this note).

Last updated: 2026-12-21

| Phase | Title | Status |
| --- | --- | --- |
| 1 | Requirements analysis | Complete |
| 2 | UI/UX design | Complete |
| 3 | Rust / Tauri architecture | Complete |
| 4 | SQLite database and migrations | Complete - M001 + M002 (schema v2) |
| 5 | Authentication (password, PIN, Hello, sessions) | Implemented, tests passing |
| 6 | Google Authenticator MFA | Implemented, tests passing |
| 7 | Email verification + password recovery | Implemented, tests passing |
| 8 | Application discovery | Implemented |
| 9 | Application protection (agent, IPC, lock prompt) | Implemented; runtime flow verified partially |
| 10 | Monitoring, events, activity logs | Implemented, tests passing |
| 11 | Profiles, schedules, Guest mode, notifications, cloud sync | Implemented (webcam capture NOT implemented) |
| 12 | Testing, audit, packaging | Core + cloud tests + frontend build + release build & smoke test passing; interactive UI walkthrough & real SMTP send remaining |

## Completed

- [x] Core crate with all services, migrations and repositories
- [x] Agent crate (`nexlock-agent.exe`)
- [x] Tauri shell (~95 commands, tray, deep links, lock prompt, sync loop)
- [x] Full React UI (13 screens) with strict TypeScript
- [x] Cloud backend crate + Neon migration + API
- [x] Offline-first queue with backoff, acks, conflicts, inbox
- [x] Docs and README + this Obsidian vault
- [x] Live cloud verification against Neon (Node smoke + Rust `cloud_live`)
- [x] Desktop debug and release binaries built and smoke-tested; agent spawned; pipe `ping`/`status` verified; `key.bin` + `nexlock.db` (v2) created
- [x] Local SMTP seeding verified in a temp dir via `nexlock_setup.exe` (`.env` auto-loaded, password encrypted)
- [x] Minor UI polish (`CloudSyncCard` "Downloaded events" label; `Settings` appearance quick-apply preserves unsaved drafts)
- [x] SMTP seeded from `.env` into real `%LOCALAPPDATA%\NEXLOCK` (`source=custom`, encrypted)
- [x] Live Neon cloud re-verification passed (`smoke_test.mjs` `ALL PASSED`, `cloud_live` 1 passed, 4 test users pruned)
- [x] Release desktop binaries + branded Windows NSIS installer (`NEXLOCK_0.1.0_x64-setup.exe`, ~3 MB) bundling `nexlock-agent.exe`, `--minimized` startup, `Start agent with Windows` auto-enabled on install/registration, update/reinstall detection, and Ko-fi links
- [x] Uninstall auth gate (`--uninstall-auth` via NSIS `ExecWait`: primary + MFA + optional email)
- [x] Agent enforcement (schedules, `require_auth_on_launch`, SHA-256 tamper check, multi-process unlock, `Win+L`/sleep relock, `Ctrl+Alt+L` hotkey) + tray WebView2 release (~10.5 MB private idle)
- [x] Real-time lockout countdown + offline Google Auth lockout reset + scanned app icons
- [x] Fresh-PC verification (auto-created `nexlock.db` v2 + `key.bin`; no personal files in installer)

## Remaining

- [ ] Interactive UI walkthrough: remaining screens (Protection elevated UAC task, Notifications, Activity Logs export, Google MFA replace/disable, Recovery flow)
- [ ] Windows Hello runtime verification
- [ ] Send a real test email / verify registration email arrives via Gmail SMTP

Related: [[Known Issues]] · [[Testing]] · [[Getting Started]]
