//! Event sync endpoints (`POST /v1/sync/push` and `POST /v1/sync/pull`).
//!
//! Push is idempotent per user: every client event has a UUID `eventId` and a
//! unique `(user_id, event_id)` constraint. Re-sending an already stored event
//! returns `status = "duplicate"` with the original server sequence. The
//! desktop only marks a queue row as synced when it receives `accepted` or
//! `duplicate` for that exact event id.
//!
//! Conflict rule: an incoming event for an entity (`entityType` + `entityId`)
//! whose `clientUpdatedAt` is strictly older than the newest already stored
//! event for the same entity is flagged `conflict` instead of silently
//! overwriting anything. The event is stored with the conflict flag and the
//! client is told `status = "conflict"`, so it can surface the conflict to the
//! user while keeping its local copy (fail-secure: nothing is auto-applied).
//!
//! Payloads are opaque JSON produced by the desktop sync queue. The desktop
//! never queues secrets (passwords, PINs, TOTP secrets, recovery codes, SMTP
//! credentials), so none of those reach this service or Neon.

use std::collections::HashMap;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::auth::require_access;
use crate::error::ApiError;
use crate::AppState;

pub const MAX_PUSH_EVENTS: usize = 100;
pub const MAX_PULL_LIMIT: i64 = 500;
pub const DEFAULT_PULL_LIMIT: i64 = 100;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushBody {
    #[serde(default)]
    pub device_id: String,
    pub events: Vec<PushEvent>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushEvent {
    pub event_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub operation: String,
    #[serde(default)]
    pub payload: Value,
    pub client_updated_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushAck {
    pub event_id: String,
    pub status: String,
    pub server_sequence: Option<i64>,
    pub conflict: bool,
    pub server_updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PushResponse {
    pub acks: Vec<PushAck>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullBody {
    /// Accepted for protocol symmetry; pull is scoped to the token's user.
    #[serde(default)]
    #[allow(dead_code)]
    pub device_id: String,
    #[serde(default)]
    pub after_sequence: i64,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PullItem {
    pub event_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub operation: String,
    pub payload: Value,
    pub client_updated_at: String,
    pub server_sequence: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PullResponse {
    pub items: Vec<PullItem>,
    pub next_sequence: i64,
    pub has_more: bool,
}

fn ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_client_ts(raw: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| ApiError::bad_request("clientUpdatedAt must be an RFC 3339 timestamp."))
}

fn validate_label(name: &str, value: &str, max: usize) -> Result<String, ApiError> {
    let v = value.trim();
    if v.is_empty() || v.len() > max || v.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request(format!(
            "{name} must be between 1 and {max} printable characters."
        )));
    }
    Ok(v.to_string())
}

pub async fn push(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PushBody>,
) -> Result<Json<PushResponse>, ApiError> {
    let claims = require_access(&state, &headers)?;
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| ApiError::unauthorized("Invalid cloud session."))?;

    if body.events.len() > MAX_PUSH_EVENTS {
        return Err(ApiError::bad_request(format!(
            "A push batch may contain at most {MAX_PUSH_EVENTS} events."
        )));
    }
    let device = body.device_id.trim().chars().take(128).collect::<String>();

    // Validate the whole batch up front so a bad item never leaves a partial
    // batch behind (the transaction below is atomic as well).
    let mut parsed: Vec<(Uuid, String, String, String, Value, DateTime<Utc>)> =
        Vec::with_capacity(body.events.len());
    for ev in &body.events {
        let event_id = Uuid::parse_str(ev.event_id.trim())
            .map_err(|_| ApiError::bad_request("eventId must be a UUID."))?;
        let entity_type = validate_label("entityType", &ev.entity_type, 64)?;
        let entity_id = validate_label("entityId", &ev.entity_id, 200)?;
        let operation = validate_label("operation", &ev.operation, 32)?;
        let client_ts = parse_client_ts(&ev.client_updated_at)?;
        let payload = if ev.payload.is_null() {
            Value::Object(serde_json::Map::new())
        } else {
            ev.payload.clone()
        };
        parsed.push((event_id, entity_type, entity_id, operation, payload, client_ts));
    }

    let mut tx: Transaction<'_, Postgres> = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::internal("begin push transaction", e))?;

    let mut acks: Vec<PushAck> = Vec::with_capacity(parsed.len());
    // Several events in one batch may target the same entity. Track the newest
    // client timestamp seen for each entity (including ones inserted earlier
    // in this batch) so an older event later in the batch is still flagged.
    let mut seen_entities: HashMap<(String, String), DateTime<Utc>> = HashMap::new();

    for (event_id, entity_type, entity_id, operation, payload, client_ts) in parsed {
        // 1. Idempotency: already stored for this user?
        let existing: Option<(i64, DateTime<Utc>, bool)> = sqlx::query_as(
            "SELECT server_sequence, server_updated_at, conflict
             FROM sync_events WHERE user_id = $1 AND event_id = $2",
        )
        .bind(user_id)
        .bind(event_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ApiError::internal("push lookup", e))?;

        if let Some((seq, updated, conflict)) = existing {
            acks.push(PushAck {
                event_id: event_id.to_string(),
                status: "duplicate".into(),
                server_sequence: Some(seq),
                conflict,
                server_updated_at: Some(ts(updated)),
            });
            continue;
        }

        // 2. Conflict detection against the newest stored event for this entity.
        let latest: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
            "SELECT MAX(client_updated_at) FROM sync_events
             WHERE user_id = $1 AND entity_type = $2 AND entity_id = $3 AND event_id <> $4",
        )
        .bind(user_id)
        .bind(&entity_type)
        .bind(&entity_id)
        .bind(event_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ApiError::internal("push conflict lookup", e))?;

        let entity_key = (entity_type.clone(), entity_id.clone());
        let mut newest: Option<DateTime<Utc>> = latest.and_then(|(t,)| t);
        if let Some(seen) = seen_entities.get(&entity_key) {
            newest = Some(match newest {
                Some(n) if n >= *seen => n,
                _ => *seen,
            });
        }
        let conflict = matches!(newest, Some(n) if n > client_ts);

        // 3. Store the event (conflict is recorded, never silently dropped).
        let inserted: (i64, DateTime<Utc>) = sqlx::query_as(
            "INSERT INTO sync_events
                 (user_id, event_id, device_id, entity_type, entity_id, operation, payload,
                  client_updated_at, conflict)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING server_sequence, server_updated_at",
        )
        .bind(user_id)
        .bind(event_id)
        .bind(&device)
        .bind(&entity_type)
        .bind(&entity_id)
        .bind(&operation)
        .bind(&payload)
        .bind(client_ts)
        .bind(conflict)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::internal("push insert", e))?;

        // 4. Denormalised projections used for reporting / future features.
        match entity_type.as_str() {
            "security_event" => {
                let _ = sqlx::query(
                    "INSERT INTO security_events
                         (user_id, event_id, entity_type, entity_id, operation, payload,
                          client_updated_at, server_sequence, device_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (user_id, event_id) DO NOTHING",
                )
                .bind(user_id)
                .bind(event_id)
                .bind(&entity_type)
                .bind(&entity_id)
                .bind(&operation)
                .bind(&payload)
                .bind(client_ts)
                .bind(inserted.0)
                .bind(&device)
                .execute(&mut *tx)
                .await;
            }
            "account_settings" => {
                let _ = sqlx::query(
                    "INSERT INTO account_settings (user_id, settings, client_updated_at, updated_at)
                     VALUES ($1, $2, $3, now())
                     ON CONFLICT (user_id) DO UPDATE
                        SET settings = EXCLUDED.settings,
                            client_updated_at = EXCLUDED.client_updated_at,
                            updated_at = now()
                      WHERE EXCLUDED.client_updated_at >= account_settings.client_updated_at",
                )
                .bind(user_id)
                .bind(&payload)
                .bind(client_ts)
                .execute(&mut *tx)
                .await;
            }
            _ => {}
        }

        match seen_entities.get(&entity_key) {
            Some(prev) if *prev >= client_ts => {}
            _ => {
                seen_entities.insert(entity_key, client_ts);
            }
        }

        acks.push(PushAck {
            event_id: event_id.to_string(),
            status: if conflict { "conflict" } else { "accepted" }.into(),
            server_sequence: Some(inserted.0),
            conflict,
            server_updated_at: Some(ts(inserted.1)),
        });
    }

    tx.commit()
        .await
        .map_err(|e| ApiError::internal("commit push transaction", e))?;

    Ok(Json(PushResponse { acks }))
}

pub async fn pull(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PullBody>,
) -> Result<Json<PullResponse>, ApiError> {
    let claims = require_access(&state, &headers)?;
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| ApiError::unauthorized("Invalid cloud session."))?;

    let after = body.after_sequence.max(0);
    let limit = body.limit.unwrap_or(DEFAULT_PULL_LIMIT).clamp(1, MAX_PULL_LIMIT);

    // Fetch one extra row to learn whether more pages remain.
    let rows: Vec<(Uuid, String, String, String, Value, DateTime<Utc>, i64)> = sqlx::query_as(
        "SELECT event_id, entity_type, entity_id, operation, payload, client_updated_at, server_sequence
         FROM sync_events
         WHERE user_id = $1 AND server_sequence > $2
         ORDER BY server_sequence ASC
         LIMIT $3",
    )
    .bind(user_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await
    .map_err(|e| ApiError::internal("pull query", e))?;

    let has_more = rows.len() as i64 > limit;
    let mut next_sequence = after;
    let mut items: Vec<PullItem> = Vec::with_capacity(limit as usize);
    for (event_id, entity_type, entity_id, operation, payload, client_ts, seq) in
        rows.into_iter().take(limit as usize)
    {
        if seq > next_sequence {
            next_sequence = seq;
        }
        items.push(PullItem {
            event_id: event_id.to_string(),
            entity_type,
            entity_id,
            operation,
            payload,
            client_updated_at: ts(client_ts),
            server_sequence: seq,
        });
    }

    Ok(Json(PullResponse {
        items,
        next_sequence,
        has_more,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_validation() {
        assert_eq!(validate_label("entityType", "  app ", 64).unwrap(), "app");
        assert!(validate_label("entityType", "", 64).is_err());
        assert!(validate_label("operation", "bad\nop", 32).is_err());
        assert!(validate_label("entityId", &"x".repeat(201), 200).is_err());
    }

    #[test]
    fn timestamp_parsing() {
        assert!(parse_client_ts("2026-01-02T03:04:05.678Z").is_ok());
        assert!(parse_client_ts("2026-01-02T03:04:05+00:00").is_ok());
        assert!(parse_client_ts("not a date").is_err());
        assert!(parse_client_ts("").is_err());
    }
}
