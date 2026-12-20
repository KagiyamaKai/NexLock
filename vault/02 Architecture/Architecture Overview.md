---
title: Architecture Overview
tags:
  - nexlock
  - architecture
---

# Architecture Overview

Part of [[00 Home]]. Formal spec: `docs/ARCHITECTURE.md`.

NEXLOCK is a Cargo workspace with two executables and one core library, plus a
React frontend and a separate optional cloud backend crate.

```mermaid
flowchart LR
    UI["NEXLOCK.exe (Tauri shell)\nReact UI + commands + tray"] -->|named pipe\nnexlock-agent-v1| AG["nexlock-agent.exe\nprocess monitor"]
    UI --> CORE["nexlock-core\nservices + repositories"]
    AG --> CORE
    CORE --> DB[("SQLite\n%LOCALAPPDATA%\\NEXLOCK\\nexlock.db")]
    CORE --> VAULT["key.bin\nDPAPI-wrapped DEK"]
    CORE --> OS["Windows APIs\nDPAPI, Hello, Toolhelp32, icons"]
    CORE -->|SMTP TLS| MAIL["Email provider\n(optional)"]
    UI -->|HTTPS JSON| CLOUD["nexlock-cloud\n(optional backend)"]
    CLOUD -->|TLS| NEON[("Neon PostgreSQL")]
```

## Layers

1. **Core library** (`crates/nexlock-core`) - all security-sensitive logic:
   crypto vault, SQLite migrations/repositories, email, Windows APIs, agent
   IPC protocol, and ten services. See [[Core Library]].

2. **Protection agent** (`agent/`) - `nexlock-agent.exe`. Polls processes,
   terminates protected apps, shows the lock prompt, verifies credentials,
   relaunches. See [[Protection Agent]].

3. **Desktop shell** (`src-tauri/`) - `NEXLOCK.exe`. Tauri 2 window/tray,
   ~95 commands, in-memory session, deep links, lock-prompt window, sync
   trigger loop. See [[Tauri Shell]].

4. **Frontend** (`src/`) - React 18 + TypeScript + Vite + Tailwind v4 + Radix
   + Lucide. See [[Frontend]].

5. **Cloud backend** (`cloud/`) - separate Cargo workspace `nexlock-cloud`
   (axum 0.8 + sqlx 0.8). The only component that reads `DATABASE_URL`. See
   [[Cloud Backend]].

## Processes and data flow

- Launch protected app -> agent sees it within ~100 ms -> terminates ->
  sends `pending` prompt -> spawns or wakes `NEXLOCK.exe --lock-prompt ...` ->
  user authenticates in the 420x380 window -> agent verifies credential itself
  -> relaunches app and tracks the PID.
- Every local security action is written to `security_events` in SQLite.
- If cloud sync is enabled, sync-relevant changes are queued in the same
  transaction (`sync_events`) and pushed later. See [[Sync Queue]].

## Key design rules

- Rust owns all security-sensitive operations; the frontend never touches
  secrets storage, SQLite, or crypto directly.
- No secrets in `localStorage`; the UI session token lives only in the shell
  process memory.
- No hardcoded credentials or keys.
- Offline is the default; cloud is optional and never consulted for local
  lock/unlock decisions. See [[Offline-First Design]].

Related: [[Runtime Processes]] · [[Local Database]] · [[Security Model]]
