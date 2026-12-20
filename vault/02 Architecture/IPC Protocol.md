---
title: IPC Protocol
tags:
  - nexlock
  - architecture
  - agent
---

# IPC Protocol (agent <-> UI)

Part of [[00 Home]]. Source: `crates/nexlock-core/src/ipc/{protocol,pipe}.rs`.

- Transport: named pipe `nexlock-agent-v1` (interprocess, generic namespace).
- Framing: newline-delimited JSON, one request -> one response.
- The agent serves connections on threads; the shell and lock prompt are
  clients with timeouts (3 s status / 10 s unlock).

## Requests - `AgentRequest`

Tag field `type`, camelCase:

| Request | Fields | Response |
| --- | --- | --- |
| `Ping` | - | `Pong` |
| `Status` | - | `Status { status: AgentStatus }` |
| `GetPending` | - | `Pending { prompt: Option<LockPromptInfo> }` |
| `SubmitUnlock` | `requestId`, `method`, `credential`, `totp?` | `Unlock { result: UnlockResult }` |
| `DismissPrompt` | `requestId` | `Ok` |
| `LockAll` | - | `Ok` |
| `Reload` | - | `Ok` |

Errors: `Error { message }` (helper `.error_message()`).

## Status payload (`AgentStatus`)

`running`, `elevated`, `paused`, `profile`, `protectedCount`, `pendingAppId`,
`pendingAppName`, `pendingRequestId`, `autostartEnabled`,
`elevatedTaskInstalled`.

## Pending prompt payload (`LockPromptInfo`)

`appId`, `appName`, `appPath`, `requestId`, `methods`, `pinEnabled`,
`helloEnabled`, `helloAvailable`, `mfaRequired`, `lockedOutSeconds`,
`lockedOutMessage`.

## Unlock result (`UnlockResult`)

`ok`, `message`, `remainingAttempts`, `lockedOutSeconds`.

## Security notes

- The **agent verifies credentials itself**: the UI only relays what the user
  typed. The TOTP secret and PIN/password hashes never cross the pipe.
- The pipe is local to the user session and carries only short-lived prompts
  and credential attempts; failed attempts are rate limited by the agent.
- The prompt window polls `GetPending` every 700 ms and closes itself when the
  prompt disappears (timeout or dismissal).

> [!info] Verified
> A unit test in `ipc` round-trips the protocol types, and the runtime test
> confirmed the pipe `\\.\pipe\nexlock-agent-v1` is created when the agent runs.

Related: [[Protection Agent]] · [[Tauri Shell]] · [[Screens]]
