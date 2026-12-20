---
title: Cloud API Reference
tags:
  - nexlock
  - cloud
  - reference
---

# Cloud API Reference

Part of [[00 Home]]. All bodies are **camelCase JSON**. Errors are
`{ "error": "message" }` with the HTTP status.

## `GET /health`

No auth. `200 { status, service, database }` or `503` when the database is
unreachable.

## `POST /v1/auth/register`

```json
{ "email": "you@example.com", "password": "at-least-10-chars" }
```

- `201 { userId, email, accessToken, refreshToken, expiresInSeconds }`
- `400` invalid email or password shorter than 10 characters
- `409` account already exists

## `POST /v1/auth/login`

Same request body.

- `200` same shape as register
- `401 { "error": "Invalid email or password." }` for unknown email or wrong password
  (the desktop client maps 401 to "Incorrect cloud email or password.")

## `POST /v1/auth/refresh`

```json
{ "refreshToken": "nxc1...." }
```

- `200 { accessToken, expiresInSeconds }`
- `401` expired/invalid token or account removed

## `POST /v1/sync/push` (Bearer access token)

```json
{
  "deviceId": "uuid-of-this-install",
  "events": [
    {
      "eventId": "uuid",
      "entityType": "security_event",
      "entityId": "42",
      "operation": "create",
      "payload": { "eventType": "login_success" },
      "clientUpdatedAt": "2026-12-21T06:00:00.000Z"
    }
  ]
}
```

Response `200`:

```json
{
  "acks": [
    {
      "eventId": "uuid",
      "status": "accepted",
      "serverSequence": 17,
      "conflict": false,
      "serverUpdatedAt": "2026-12-21T06:00:01.020Z"
    }
  ]
}
```

- `status`: `accepted` | `duplicate` | `conflict`
- `duplicate`: the eventId was already stored for this user; original sequence kept.
- `conflict`: stored with `conflict = true`; `clientUpdatedAt` older than newest same-entity event.
- `400`: batch > 100 events, non-UUID eventId, bad `clientUpdatedAt`, empty labels.
- `401`: missing/expired/wrong-kind bearer token.

## `POST /v1/sync/pull` (Bearer access token)

```json
{ "deviceId": "uuid", "afterSequence": 0, "limit": 100 }
```

Response `200`:

```json
{
  "items": [
    {
      "eventId": "uuid",
      "entityType": "protected_app",
      "entityId": "5",
      "operation": "create",
      "payload": { "name": "Notepad" },
      "clientUpdatedAt": "2026-12-21T06:00:00.000Z",
      "serverSequence": 17
    }
  ],
  "nextSequence": 17,
  "hasMore": false
}
```

- `limit` is clamped to 1..500 (default 100).
- Items are ordered by ascending `serverSequence` for the token's user.
- `nextSequence` = max returned sequence, or `afterSequence` if none.

## Event payloads queued by the desktop

| entityType | operation examples | payload |
| --- | --- | --- |
| `security_event` | `create` | `{ eventType, severity, description, createdAt, ... }` |
| `protected_app` | `create`, `update`, `delete` | app name, path, enabled flag (no secrets) |
| `app_rule` | `upsert` | rule fields (requirements, timeouts, schedule) |
| `account_settings` | `update` | non-secret settings snapshot |
| `profile` | `create`, `update`, `delete` | profile name/description |

Related: [[Cloud Backend]] · [[Cloud Sync Client]] · [[Sync Queue]]
