---
title: Protection Agent
tags:
  - nexlock
  - architecture
  - agent
---

# Protection Agent (`nexlock-agent.exe`)

Part of [[00 Home]]. Source: `agent/src/main.rs`.

## Loop

```mermaid
flowchart TD
    A[Start] --> B[Acquire mutex Local\\NEXLOCK_Agent]
    B --> C[Serve named pipe nexlock-agent-v1]
    C --> D[Every ~100 ms: snapshot processes via Toolhelp32]
    D --> E{Matches enabled protected app by full canonical path?}
    E -- no --> D
    E -- yes --> F{Allowed PID / paused?}
    F -- yes --> D
    F -- no --> G[TerminateProcess]
    G --> H{Terminated?}
    H -- no (elevated / access denied) --> I[Log throttled suspicious_activity] --> D
    H -- yes --> J[Create pending prompt + request id]
    J --> K[Show lock-prompt window in NEXLOCK.exe]
    K --> L[User submits credential via pipe]
    L --> M{Lockout?}
    M -- yes --> N[Reject with lockout seconds] --> D
    M -- no --> O[authenticate_primary + optional TOTP]
    O -- fail --> P[Record attempt; return remaining attempts] --> D
    O -- ok --> Q[Relaunch exe; allow PID; log app_unlocked] --> D
```

## Behaviour details

- **Reload**: protected apps and rules are reloaded every 2 s and on `Reload`
  requests, so changes in the UI take effect quickly.
- **Prompt timeout**: 180 s; expired prompts are dismissed.
- **Pause**: while paused, launches are not blocked (logged as protection
  paused in events).
- **Lock all**: terminates all tracked unlocked PIDs and clears the allowed
  set.
- **Relock**: tracked unlocked PIDs are dropped when the process exits or a
  configured timeout/inactivity rule fires.
- **Matching**: normalized canonical paths only. NEXLOCK's own binaries are
  never protected. Name-only matches are never terminated.
- **TOTP**: required at unlock only when `require_mfa_for_unlock` is enabled.
- **Windows Hello**: verified inside the agent via WinRT (no secret passes
  through the pipe).
- **Event logging**: `app_launch_blocked`, `app_unlocked`,
  `app_access_denied`, `app_unlocked_failed`, `lock_all`, `suspicious_activity`.

## Honest limitations

> [!warning] User-mode boundary
> The standard agent runs at the user's integrity level. It cannot terminate
> elevated processes or processes of other users. Failed termination attempts
> are logged as `suspicious_activity` (throttled, every 60 s).
> The optional elevated task (Task Scheduler, logon, highest privileges)
> extends coverage to elevated apps but still is not a security boundary.

- Relaunched apps lose original command-line arguments.
- Store/UWP apps without a normal `.exe` are not covered.
- Safe Mode, another OS, or an administrator stopping the agent are outside
  its control.

Related: [[IPC Protocol]] · [[Tauri Shell]] · [[Threat Model & Limitations]]
