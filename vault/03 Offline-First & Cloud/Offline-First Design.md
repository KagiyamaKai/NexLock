---
title: Offline-First Design
tags:
  - nexlock
  - sync
  - cloud
---

# Offline-First Design

Part of [[00 Home]].

> [!abstract] Core promise
> NEXLOCK never needs the internet to protect your applications. The cloud is an
> optional backup and sync layer, never a single point of failure.

## What works offline

| Capability | Offline? |
| --- | --- |
| Master password, PIN, Windows Hello unlock | Yes |
| Google Authenticator TOTP + recovery codes | Yes |
| Protection monitoring, lock prompt, rules, profiles, Guest mode | Yes |
| Activity log, notifications, lockouts, session timeout | Yes |
| Email verification / password recovery / alert emails | No (needs SMTP) |
| Cloud sign-in / sync | No (queued, optional) |

## Rules

1. **Cloud is optional.** Sync stays disabled until the user saves a server URL
   and signs in or registers a cloud account.
2. **Never consult the cloud for local decisions.** Lock/unlock and protection
   are decided locally by Rust.
3. **Queue, don't lose.** Sync-relevant changes are appended to the local
   `sync_events` table in the same SQLite transaction as the change itself,
   but only while `cloud_enabled` is true. See [[Sync Queue]].
4. **Acknowledge before synced.** A row becomes `synced` only when the server
   returns `accepted` or `duplicate` for that exact event id.
5. **Backoff, not busy loops.** Failures double a delay from 30 s up to 1 h
   plus jitter. A 30 s local timer skips sync while backoff is active. No
   continuous pings.
6. **Fail-secure.** Pulled events from other devices are stored in
   `cloud_events_inbox` for review and are **never auto-applied** to local
   security configuration.
7. **Conflicts are visible.** Older events for an entity that changed more
   recently elsewhere are kept as status `conflict` with an explanation.
8. **Sign-out keeps the queue.** Pending and conflict rows stay locally; local
   changes made while signed out are not queued until the next sign-in, which
   backfills `security_events` and `account_settings`.
9. **Small UI footprint.** A "Cloud offline - changes queued" sidebar pill and
   the Cloud sync status badge; no modal interruption.

## What is never uploaded

- Master password or PIN (only hashes exist locally; neither is queued).
- Google Authenticator TOTP secret (encrypted locally only).
- Recovery codes (hashed locally only).
- SMTP password (DPAPI/AES-GCM vault locally only).
- Cloud tokens are stored **encrypted** locally (`cloud_access_token_enc`,
  `cloud_refresh_token_enc`).

## Failure behaviour

| Failure | What happens |
| --- | --- |
| Server unreachable / timeout | Events stay `pending`, attempts++, error text stored, backoff scheduled, `state = offline/retrying` |
| HTTP 500 or malformed response | Same as unreachable; nothing is marked synced |
| Missing ack for an event | Row stays pending with backoff |
| Ack `conflict` | Row marked `conflict`, server sequence stored, conflict count surfaced |
| HTTP 401 | Refresh once; if refresh fails, tokens cleared, sync disabled, user asked to sign in again; queue kept |
| Pull failure | Push results already confirmed stay confirmed; pull retried later |

Related: [[Sync Queue]] · [[Cloud Sync Client]] · [[Cloud Backend]] · [[Security Model]]
