---
title: Glossary
tags:
  - nexlock
  - reference
---

# Glossary

Part of [[00 Home]].

| Term | Meaning |
| --- | --- |
| **Agent** | `nexlock-agent.exe`; background process that enforces protected apps |
| **Ack** | Server response in `/v1/sync/push` confirming an event (`accepted` / `duplicate` / `conflict`) |
| **Argon2id** | Memory-hard password hashing function used for master password, PIN, cloud password |
| **Backfill** | Queueing pre-existing local `security_events` / `account_settings` on cloud sign-in |
| **Cloud sync** | Optional event backup/sync to the `nexlock-cloud` backend + Neon |
| **Conflict** | An event older than the newest stored event for the same entity; kept with status `conflict` |
| **Cursor** | `cloud_pull_cursor`; last seen server sequence for pull pagination |
| **DEK** | 32-byte random data encryption key for AES-256-GCM, wrapped by DPAPI in `key.bin` |
| **DPAPI** | Windows Data Protection API (CurrentUser scope) protecting `key.bin` |
| **Force sync** | Sync that ignores backoff, triggered by "Sync now", sign-in, or register |
| **Guest mode** | Active profile `Guest` with stricter rules; leaving requires authentication |
| **Inbox** | `cloud_events_inbox`; pulled events kept for review, never auto-applied |
| **Lock prompt** | 420x380 window asking for credentials when a protected app is launched |
| **MFA** | Google Authenticator TOTP as second factor for sensitive actions |
| **Pepper** | Random 32-byte key stored with the DEK, used for HMAC of email codes |
| **Pending** | Queue status for events not yet acknowledged by the server |
| **Primary auth** | Password, PIN, or Windows Hello |
| **Profile** | Named rule set (Default, Work, Guest, custom) |
| **Queue** | `sync_events`; durable pending sync events in local SQLite |
| **Reauth** | Fresh confirmation of identity for a sensitive operation |
| **Recovery code** | Single-use `XXXX-XXXX-XXXX` code for losing the authenticator |
| **Sequence** | `server_sequence`; monotonic server order for pull |
| **TOTP** | Time-based one-time password (RFC 6238) shown in Google Authenticator |
| **WAL** | SQLite write-ahead logging mode used by `nexlock.db` |
| **windres shim** | `tools/bin/windres.exe` wrapper that fixes GNU builds in paths with spaces |

Related: [[00 Home]] · [[Cloud API Reference]] · [[Security Model]]
