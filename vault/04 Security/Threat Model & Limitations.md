---
title: Threat Model & Limitations
tags:
  - nexlock
  - security
  - limitations
---

# Threat Model & Limitations

Part of [[00 Home]].

## What NEXLOCK protects against

- A casual user on the same Windows account or a shared PC opening a protected
  application without knowing the password / PIN / Hello / TOTP.
- Accidental exposure of selected apps (for example a browser profile, game, or
  work tool on a family PC).
- Reuse of an unlocked app after a timeout, or opening it again after restart.

## Explicitly NOT claimed

> [!warning] Honest scope
> NEXLOCK is a user-mode application lock. It is not a security boundary against
> local administrators, malware, Safe Mode, boot media, or anyone who can kill
> processes or edit local files.

- Protection against local administrators, malware running as the user or
  SYSTEM, Safe Mode / offline modification, or anyone who stops the agent.
- Blocking elevated processes unless the **optional elevated agent task** is
  installed (one-time UAC approval; still not tamper-proof).
- Windows AppLocker is not available on Windows 11 Pro; WDAC / App Control is
  an admin-deployed policy without per-launch prompts, so it is not used.
- UWP / Store apps without a normal executable path.
- Original command-line arguments are lost when a protected app is relaunched.
- A locked app may briefly appear before termination (~100 ms polling).
- NEXLOCK never terminates processes that do not match a configured protected
  executable path and never interferes with Windows security software.
- **Intruder webcam capture is not implemented.** Settings show the option
  disabled with a note; `intruder_captures` returns an empty list; no camera
  access happens.

## Cloud-specific considerations

- Cloud sync is optional; it cannot lock you out or weaken local protection.
- Transport should be HTTPS in deployments; the backend returns generic errors
  and never logs credentials.
- No server-side token revocation list or rate limiting yet (see
  `cloud/README.md`); rotate `CLOUD_TOKEN_SECRET` to revoke all tokens.
- Downloaded events from other devices are never auto-applied (fail-secure).
- The cloud database never stores plaintext local secrets - see
  [[Secrets Handling]].

## Data location

- `%LOCALAPPDATA%\NEXLOCK\nexlock.db` (+ `-wal`, `-shm`), `key.bin`, `icons\`.
- Removing `key.bin` makes encrypted secrets unrecoverable.
- A local administrator can reset the data directory; this is documented in
  the app and is not a silent bypass.

Related: [[Security Model]] · [[Protection Agent]] · [[Known Issues]]
