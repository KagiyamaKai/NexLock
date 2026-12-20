---
title: Sync Queue
tags:
  - nexlock
  - sync
  - database
---

# Sync Queue (`sync_events`)

Part of [[00 Home]]. Source:
`crates/nexlock-core/src/database/repositories/sync.rs`,
migration `M002_CLOUD_SYNC`.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> pending: local change while cloud_enabled
    pending --> pending: transport error / missing ack (attempts++, backoff)
    pending --> synced: server ack accepted or duplicate
    pending --> conflict: server ack conflict (older version)
    synced --> [*]
    conflict --> [*]
```

## Row fields

| Field | Meaning |
| --- | --- |
| `event_id` | UUID v4, unique, generated locally |
| `entity_type` | `security_event`, `protected_app`, `app_rule`, `account_settings`, `profile` |
| `entity_id` | Local row id or `"local"` |
| `operation` | `create`, `update`, `delete` |
| `payload` | JSON snapshot of non-secret fields |
| `client_updated_at` | ISO timestamp used for conflict detection |
| `status` | `pending`, `synced`, `conflict` |
| `attempts` | Failed attempts so far |
| `next_attempt_at` | Backoff deadline |
| `last_attempt_at`, `last_error` | Diagnostics shown in the Cloud sync queue table |
| `server_sequence` | Server sequence from the ack (or null) |
| `synced_at` | Time of confirmed sync |

## Hooks

`enqueue_if_enabled` is called inside repository mutations, in the same
transaction:

- `insert_event` -> `security_event` / `create`
- `insert_protected_app`, `set_app_enabled`, `delete_protected_app` -> `protected_app`
- `upsert_rule` -> `app_rule`
- `save_app_settings` -> `account_settings`
- `insert_profile`, `update_profile`, `delete_profile` -> `profile`

It is a no-op unless the `cloud_enabled` setting is true, and it never fails
the caller's local operation.

## Backoff

`delay = min(30 << attempts.clamp(0,7), 3600) + jitter` seconds. A forced sync
("Sync now", sign-in, register) clears backoff and pushes immediately.

## Inbox

`cloud_events_inbox` stores pulled items keyed by unique `event_id`, with
`server_sequence`, `payload`, `client_updated_at`, `received_at`. It is for
review only.

## Inspecting the queue

- UI: **Settings > Cloud sync > Sync queue** (last 30 rows) and downloaded events.
- Commands: `cloud_queue(limit)`, `cloud_inbox(limit)`, `cloud_status`.

Related: [[Offline-First Design]] · [[Cloud Sync Client]] · [[Local Database]] · [[Cloud API Reference]]
