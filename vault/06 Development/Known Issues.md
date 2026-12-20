---
title: Known Issues
tags:
  - nexlock
  - development
  - limitations
---

# Known Issues & Open Risks

Part of [[00 Home]].

## Functional gaps

- **Intruder webcam capture is not implemented.** No camera crate is wired.
  The Settings UI shows the controls disabled with an explanation and
  `intruder_captures` returns an empty list. Documented as a limitation.
- **Cloud backend scope**: email verification, MFA metadata, and password
  reset tokens exist only as SQL tables; no cloud endpoints yet. Registration
  and recovery are local desktop flows.
- **Cloud token revocation / rate limiting** are not implemented server-side;
  rotate `CLOUD_TOKEN_SECRET` to revoke all tokens. Put public deployments
  behind a proxy with request limits.
- **UWP / Store apps** without a normal `.exe` are not protectable.
- **Relaunched apps** lose their original command-line arguments.

## Runtime items still to verify interactively

- [ ] Complete onboarding and unlock flows through the UI
- [ ] Lock prompt against a real protected application (block, prompt,
      authenticate, relaunch)
- [ ] Windows Hello availability and verification prompt on this machine
- [ ] Tray icon menu (Show, Lock all, Quit) and hide-to-tray on close
- [ ] "Start with Windows" registry write and elevated agent task (UAC)
- [ ] SMTP save from the Settings UI and a real test email
- [ ] Conflict and offline indicator visuals with a real outage

## Environment quirks

- GNU `windres` fails on workspace paths containing spaces -> use
  `tools/bin/windres.exe` first on PATH (see [[Build Notes]]).
- Neon's `channel_binding=require` query parameter is stripped by the backend;
  sqlx adds `sslmode=require` for remote hosts automatically.
- Neon cold start (scale-to-zero) can make the first request take a few
  seconds; the backend retries connections and has a 15 s acquire timeout.
- Test users created by the live tests (`nexlock-live-*@example.com`,
  `nexlock-e2e-*@example.com`) can be pruned with
  `cloud/examples/prune_test_users.rs`.

## Resolved during development

- `windres` failure on paths with spaces (shim).
- `account.rs::insert_user` placeholder mismatch.
- Used email tokens kept for idempotent link verification.
- `validate_session` now updates `active` / `last_seen_at`.
- `dashboard_summary` deadlock fixed by releasing the DB lock before
  notification counts.
- `sync_now` pull cursor / `hasMore` loop handling.

Related: [[Threat Model & Limitations]] · [[Development Progress]]
