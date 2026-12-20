---
title: Runtime Processes
tags:
  - nexlock
  - architecture
---

# Runtime Processes

Part of [[00 Home]].

| Process | Path | Role |
| --- | --- | --- |
| `NEXLOCK.exe` | `src-tauri/` | Tauri shell: UI window, tray, commands, session, deep links, lock-prompt window |
| `nexlock-agent.exe` | `agent/` | Background protection agent: process polling, enforcement, credential checks |
| `nexlock-cloud.exe` | `cloud/` | Optional cloud backend in front of Neon PostgreSQL |

Both desktop binaries must live in the **same directory**; the shell starts
`nexlock-agent.exe` from its own folder (`NEXLOCK_AGENT_EXE` overrides).

## Single instance

- Shell: `tauri-plugin-single-instance`. A second launch with
  `--lock-prompt <app_id> --request-id <rid>` forwards to the running instance,
  which opens/shows the lock-prompt window. Any other second launch shows the
  main window.
- Agent: named mutex `Local\NEXLOCK_Agent`, so only one agent runs per user
  session.

## Local data directory

Default `%LOCALAPPDATA%\NEXLOCK\` (override with `NEXLOCK_DATA_DIR`):

| File | Purpose |
| --- | --- |
| `nexlock.db` (+ `-wal`, `-shm`) | SQLite database (WAL mode) |
| `key.bin` | DPAPI-wrapped data encryption key and pepper (`NXLK1` magic) |
| `icons\*.png` | Extracted application icons |

## Runtime verification so far

> [!success] Verified on the development machine
> Launching the debug build created `key.bin` and `nexlock.db`, opened the
> `NEXLOCK` main window, started `nexlock-agent.exe`, and exposed the named
> pipe `\\.\pipe\nexlock-agent-v1`.

> [!question] Still to verify interactively
> Full onboarding through the UI, lock-prompt flow against a protected app,
> Windows Hello prompt, tray behaviour, elevated task installation.

Related: [[Architecture Overview]] · [[Protection Agent]] · [[Tauri Shell]]
