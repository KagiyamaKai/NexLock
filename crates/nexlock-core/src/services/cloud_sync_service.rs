//! Optional Neon cloud sync client (offline-first).
//!
//! Local security never depends on this module. Local changes are queued in
//! the SQLite `sync_events` table (same transaction as the change) whenever
//! cloud sync is enabled. The queue is durable and is never discarded: events
//! stay `pending` until the cloud server explicitly acknowledges them, with
//! exponential backoff on failure. Conflicts are flagged, never silently
//! overwritten. Pulled events are stored in a local inbox and never modify
//! local security configuration automatically (fail-secure).
//!
//! The Neon connection string lives only in the separate cloud backend
//! (`NEXLOCK/cloud`). The desktop app talks HTTPS/JSON to that backend.

use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::errors::{AppError, AppResult};
use crate::util::{is_expired, now_iso, now_plus_secs, seconds_since, validate_email};
use crate::Core;

const ACCESS_TOKEN_KEY: &str = "cloud_access_token_enc";
const ACCESS_EXPIRES_KEY: &str = "cloud_access_expires_at";
const REFRESH_TOKEN_KEY: &str = "cloud_refresh_token_enc";
const EMAIL_KEY: &str = "cloud_email";
const USER_ID_KEY: &str = "cloud_user_id";
const SERVER_URL_KEY: &str = "cloud_server_url";
const ENABLED_KEY: &str = "cloud_enabled";
const ONLINE_KEY: &str = "cloud_online";
const LAST_SYNC_KEY: &str = "cloud_last_sync_at";
const LAST_ATTEMPT_KEY: &str = "cloud_last_attempt_at";
const LAST_ERROR_KEY: &str = "cloud_last_error";
const BACKOFF_KEY: &str = "cloud_backoff_until";
const FAILURES_KEY: &str = "cloud_failure_count";
const PULL_CURSOR_KEY: &str = "cloud_pull_cursor";
const DEVICE_ID_KEY: &str = "cloud_device_id";
const BATCH_SIZE: i64 = 50;
const PULL_LIMIT: i64 = 100;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn encrypt_setting(core: &Core, conn: &rusqlite::Connection, key: &str, plaintext: &str) -> AppResult<()> {
    let blob = core.vault.encrypt(plaintext.as_bytes())?;
    repo::set_raw(conn, key, &b64().encode(blob))
}

fn decrypt_setting(core: &Core, conn: &rusqlite::Connection, key: &str) -> Option<String> {
    let raw = repo::get_raw(conn, key).ok().flatten()?;
    let blob = b64().decode(raw.as_bytes()).ok()?;
    let plain = core.vault.decrypt(&blob).ok()?;
    String::from_utf8(plain).ok()
}

fn setting(conn: &rusqlite::Connection, key: &str) -> Option<String> {
    repo::get_raw(conn, key).ok().flatten().filter(|v| !v.is_empty())
}

/// Environment override for the cloud backend base URL (e.g. `https://...`).
pub fn env_server_url() -> Option<String> {
    std::env::var("NEXLOCK_CLOUD_URL").ok().and_then(|v| normalize_server_url(&v).ok())
}

fn normalize_server_url(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AppError::Validation("Enter the cloud server URL.".into()));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| AppError::Validation("Enter a valid http:// or https:// server URL.".into()))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err(AppError::Validation("The cloud server URL must start with http:// or https://.".into())),
    }
    if parsed.host_str().is_none() {
        return Err(AppError::Validation("The cloud server URL must include a host name.".into()));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::Validation("The cloud server URL must not contain a query string or fragment.".into()));
    }
    Ok(trimmed.to_string())
}

fn resolve_server_url(core: &Core, override_url: Option<&str>) -> AppResult<String> {
    if let Some(u) = override_url.filter(|u| !u.trim().is_empty()) {
        return normalize_server_url(u);
    }
    let stored = {
        let conn = core.db.lock();
        setting(&conn, SERVER_URL_KEY)
    };
    if let Some(u) = stored {
        return normalize_server_url(&u);
    }
    env_server_url().ok_or_else(|| {
        AppError::Validation("Enter the URL of your NEXLOCK cloud server (for example http://127.0.0.1:8787).".into())
    })
}

fn device_id(core: &Core) -> String {
    let mut conn = core.db.lock();
    if let Some(id) = setting(&conn, DEVICE_ID_KEY) {
        return id;
    }
    let id = uuid::Uuid::new_v4().to_string();
    let _ = repo::set_raw(&conn, DEVICE_ID_KEY, &id);
    id
}

// ---------------------------------------------------------------------------
// HTTP transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum HttpError {
    Network(String),
    Status(u16, String),
}

impl HttpError {
    fn message(&self) -> String {
        match self {
            HttpError::Network(m) => format!("Cloud server unreachable: {m}"),
            HttpError::Status(code, m) => {
                if m.is_empty() {
                    format!("Cloud server returned HTTP {code}.")
                } else {
                    m.clone()
                }
            }
        }
    }
    fn is_unauthorized(&self) -> bool {
        matches!(self, HttpError::Status(401, _))
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthResponse {
    user_id: String,
    email: String,
    access_token: String,
    refresh_token: String,
    expires_in_seconds: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshResponse {
    access_token: String,
    expires_in_seconds: i64,
}

#[derive(Debug, Deserialize)]
struct PushResponse {
    acks: Vec<CloudEventAck>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PullResponse {
    items: Vec<CloudPullItem>,
    next_sequence: i64,
    has_more: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialsBody<'a> {
    email: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RefreshBody<'a> {
    refresh_token: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PushBody<'a> {
    device_id: &'a str,
    events: Vec<CloudPushItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PullBody<'a> {
    device_id: &'a str,
    after_sequence: i64,
    limit: i64,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
}

fn api_post<T: serde::de::DeserializeOwned>(
    server_url: &str,
    path: &str,
    token: Option<&str>,
    body: &impl Serialize,
) -> Result<T, HttpError> {
    let url = format!("{server_url}{path}");
    let mut req = agent().post(&url).set("Content-Type", "application/json").set("Accept", "application/json");
    if let Some(t) = token {
        req = req.set("Authorization", &format!("Bearer {t}"));
    }
    match req.send_json(body) {
        Ok(resp) => resp
            .into_json::<T>()
            .map_err(|e| HttpError::Network(format!("Invalid response from cloud server: {e}"))),
        Err(ureq::Error::Status(code, resp)) => {
            let msg = resp
                .into_json::<ErrorBody>()
                .map(|b| b.error)
                .unwrap_or_default();
            Err(HttpError::Status(code, msg))
        }
        Err(ureq::Error::Transport(t)) => Err(HttpError::Network(t.to_string())),
    }
}

// ---------------------------------------------------------------------------
// Token storage
// ---------------------------------------------------------------------------

fn store_auth(core: &Core, server_url: &str, auth: &AuthResponse) -> AppResult<()> {
    let mut conn = core.db.lock();
    encrypt_setting(core, &conn, ACCESS_TOKEN_KEY, &auth.access_token)?;
    encrypt_setting(core, &conn, REFRESH_TOKEN_KEY, &auth.refresh_token)?;
    repo::set_raw(&conn, ACCESS_EXPIRES_KEY, &now_plus_secs(auth.expires_in_seconds.max(30) - 30))?;
    repo::set_raw(&conn, EMAIL_KEY, &auth.email.trim().to_lowercase())?;
    repo::set_raw(&conn, USER_ID_KEY, &auth.user_id)?;
    repo::set_raw(&conn, SERVER_URL_KEY, server_url)?;
    repo::set_bool(&conn, ENABLED_KEY, true)?;
    Ok(())
}

fn clear_tokens(core: &Core) -> AppResult<()> {
    let conn = core.db.lock();
    repo::delete_raw(&conn, ACCESS_TOKEN_KEY)?;
    repo::delete_raw(&conn, REFRESH_TOKEN_KEY)?;
    repo::delete_raw(&conn, ACCESS_EXPIRES_KEY)?;
    repo::set_bool(&conn, ENABLED_KEY, false)?;
    Ok(())
}

fn is_signed_in(conn: &rusqlite::Connection) -> bool {
    setting(conn, REFRESH_TOKEN_KEY).is_some()
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

pub fn status(core: &Core) -> CloudSyncStatus {
    let conn = core.db.lock();
    let enabled = repo::get_bool(&conn, ENABLED_KEY, false);
    let signed_in = is_signed_in(&conn);
    let email = setting(&conn, EMAIL_KEY);
    let server_url = setting(&conn, SERVER_URL_KEY).or_else(env_server_url);
    let online = repo::get_bool(&conn, ONLINE_KEY, true);
    let last_sync_at = setting(&conn, LAST_SYNC_KEY);
    let last_attempt_at = setting(&conn, LAST_ATTEMPT_KEY);
    let last_error = setting(&conn, LAST_ERROR_KEY);
    let (pending, failed, synced, conflicts) = repo::counts(&conn).unwrap_or((0, 0, 0, 0));
    let state = if !enabled {
        if signed_in { "signed_out" } else { "disabled" }
    } else if !signed_in {
        "signed_out"
    } else if !online {
        "offline"
    } else if pending > 0 && failed > 0 {
        "retrying"
    } else if pending > 0 {
        "pending"
    } else if conflicts > 0 && synced == 0 {
        "conflict"
    } else {
        "synced"
    };
    CloudSyncStatus {
        enabled,
        signed_in,
        email,
        server_url,
        online,
        last_sync_at,
        last_attempt_at,
        last_error,
        pending_events: pending,
        failed_events: failed,
        synced_events: synced,
        state: state.to_string(),
    }
}

pub fn set_server_url(core: &Core, raw_url: &str) -> AppResult<CloudSyncStatus> {
    let url = normalize_server_url(raw_url)?;
    {
        let conn = core.db.lock();
        repo::set_raw(&conn, SERVER_URL_KEY, &url)?;
    }
    Ok(status(core))
}

// ---------------------------------------------------------------------------
// Account sign-in / registration / sign-out
// ---------------------------------------------------------------------------

fn finish_sign_in(core: &Core, server_url: &str, auth: AuthResponse) -> AppResult<CloudSignInResult> {
    store_auth(core, server_url, &auth)?;
    {
        let mut conn = core.db.lock();
        repo::clear_backoff(&conn)?;
        repo::delete_raw(&conn, LAST_ERROR_KEY)?;
        repo::set_bool(&conn, ONLINE_KEY, true)?;
        repo::set_i64(&conn, FAILURES_KEY, 0)?;
        // Queue everything that happened before cloud sync was switched on.
        repo::backfill_security_events(&conn)?;
        repo::enqueue(
            &conn,
            "account_settings",
            "local",
            "update",
            serde_json::json!({ "email": auth.email, "cloudUserId": auth.user_id }),
        )?;
        repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: repo::get_user(&conn)?.map(|u| u.id),
                event_type: "cloud_sign_in",
                severity: "info",
                description: "Connected to the NEXLOCK cloud account. Local security continues to work offline.",
                app_id: None,
                metadata: None,
            },
        )?;
    }
    Ok(CloudSignInResult {
        email: auth.email,
        cloud_user_id: auth.user_id,
        status: status(core),
    })
}

/// Sign in to an existing cloud account. Never affects local unlock.
pub fn sign_in(core: &Core, creds: &CloudCredentials) -> AppResult<CloudSignInResult> {
    let email = validate_email(&creds.email).map_err(AppError::Validation)?;
    if creds.password.is_empty() {
        return Err(AppError::Validation("Enter your cloud account password.".into()));
    }
    let server_url = resolve_server_url(core, creds.server_url.as_deref())?;
    let body = CredentialsBody {
        email: &email,
        password: &creds.password,
    };
    match api_post::<AuthResponse>(&server_url, "/v1/auth/login", None, &body) {
        Ok(auth) => finish_sign_in(core, &server_url, auth),
        Err(HttpError::Status(401, _)) => Err(AppError::Cloud("Incorrect cloud email or password.".into())),
        Err(HttpError::Status(404, _)) => Err(AppError::Cloud(
            "No cloud account exists for that email. Create one first.".into(),
        )),
        Err(e) => Err(AppError::Cloud(e.message())),
    }
}

/// Create a cloud account and sign in. The cloud password is separate from the
/// local master password; it is sent over the configured server connection.
pub fn register(core: &Core, creds: &CloudCredentials) -> AppResult<CloudSignInResult> {
    let email = validate_email(&creds.email).map_err(AppError::Validation)?;
    if creds.password.len() < 8 {
        return Err(AppError::Validation("Use a cloud password with at least 8 characters.".into()));
    }
    let server_url = resolve_server_url(core, creds.server_url.as_deref())?;
    let body = CredentialsBody {
        email: &email,
        password: &creds.password,
    };
    match api_post::<AuthResponse>(&server_url, "/v1/auth/register", None, &body) {
        Ok(auth) => finish_sign_in(core, &server_url, auth),
        Err(HttpError::Status(409, _)) => Err(AppError::Cloud(
            "A cloud account with that email already exists. Sign in instead.".into(),
        )),
        Err(e) => Err(AppError::Cloud(e.message())),
    }
}

/// Disconnect the cloud account. Pending events are kept (never discarded) and
/// will be pushed after signing in again.
pub fn sign_out(core: &Core) -> AppResult<CloudSyncStatus> {
    clear_tokens(core)?;
    {
        let mut conn = core.db.lock();
        repo::set_bool(&conn, ONLINE_KEY, true)?;
        repo::delete_raw(&conn, BACKOFF_KEY)?;
        repo::delete_raw(&conn, LAST_ERROR_KEY)?;
        repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: repo::get_user(&conn)?.map(|u| u.id),
                event_type: "cloud_sign_out",
                severity: "info",
                description: "Disconnected from the NEXLOCK cloud account. Pending sync items are kept on this device.",
                app_id: None,
                metadata: None,
            },
        )?;
    }
    Ok(status(core))
}

fn refresh_access_token(core: &Core, server_url: &str) -> Result<String, HttpError> {
    let refresh = {
        let conn = core.db.lock();
        decrypt_setting(core, &conn, REFRESH_TOKEN_KEY)
    };
    let Some(refresh) = refresh else {
        return Err(HttpError::Status(401, "Cloud session not found. Sign in again.".into()));
    };
    let resp: RefreshResponse = api_post(server_url, "/v1/auth/refresh", None, &RefreshBody { refresh_token: &refresh })?;
    let conn = core.db.lock();
    encrypt_setting(core, &conn, ACCESS_TOKEN_KEY, &resp.access_token)
        .map_err(|e| HttpError::Status(500, e.to_string()))?;
    let _ = repo::set_raw(&conn, ACCESS_EXPIRES_KEY, &now_plus_secs(resp.expires_in_seconds.max(30) - 30));
    Ok(resp.access_token)
}

fn valid_access_token(core: &Core, server_url: &str) -> Result<String, HttpError> {
    let (token, expires) = {
        let conn = core.db.lock();
        (decrypt_setting(core, &conn, ACCESS_TOKEN_KEY), setting(&conn, ACCESS_EXPIRES_KEY))
    };
    if let Some(token) = token {
        if expires.as_deref().map(|e| !is_expired(e)).unwrap_or(false) {
            return Ok(token);
        }
    }
    refresh_access_token(core, server_url)
}

fn backoff_seconds(attempts_so_far: i64) -> i64 {
    let exp = attempts_so_far.clamp(0, 7) as u32;
    (30i64 << exp).min(3600)
}

fn jitter() -> i64 {
    (chrono::Utc::now().timestamp().rem_euclid(7)).abs()
}

fn record_network_failure(core: &Core, message: &str) -> String {
    let failures = {
        let conn = core.db.lock();
        let f = repo::get_i64(&conn, FAILURES_KEY, 0) + 1;
        repo::set_i64(&conn, FAILURES_KEY, f).ok();
        repo::set_bool(&conn, ONLINE_KEY, false).ok();
        repo::set_raw(&conn, LAST_ERROR_KEY, message).ok();
        let delay = backoff_seconds(f - 1) + jitter();
        repo::set_raw(&conn, BACKOFF_KEY, &now_plus_secs(delay)).ok();
        f
    };
    let _ = failures;
    message.to_string()
}

// ---------------------------------------------------------------------------
// Synchronisation
// ---------------------------------------------------------------------------

/// Push pending events, then pull new cloud events. `force` ignores the
/// backoff timer (explicit "Sync now"). This performs blocking network I/O and
/// must run on a blocking thread. It never returns an error for network
/// problems: those are reflected in the returned status so the local UI keeps
/// working offline.
pub fn sync_now(core: &Core, force: bool) -> SyncRunResult {
    let mut result = SyncRunResult {
        status: status(core),
        pushed: 0,
        pulled: 0,
        conflicts: 0,
    };
    if !result.status.enabled || !result.status.signed_in {
        return result;
    }
    let Some(server_url) = result.status.server_url.clone() else {
        result.status.last_error = Some("No cloud server URL is configured.".into());
        return result;
    };
    if !force {
        let conn = core.db.lock();
        if let Some(until) = setting(&conn, BACKOFF_KEY) {
            if !is_expired(&until) {
                // Backoff still active: do not contact the server.
                return result;
            }
        }
    } else {
        let conn = core.db.lock();
        let _ = repo::clear_backoff(&conn);
    }

    let device = device_id(core);
    {
        let conn = core.db.lock();
        let _ = repo::set_raw(&conn, LAST_ATTEMPT_KEY, &now_iso());
    }

    let mut token = match valid_access_token(core, &server_url) {
        Ok(t) => t,
        Err(e) if e.is_unauthorized() => {
            let _ = clear_tokens(core);
            let _ = record_network_failure(core, "Cloud session expired. Sign in again. Local security is unaffected.");
            result.status = status(core);
            return result;
        }
        Err(e) => {
            let _ = record_network_failure(core, &e.message());
            result.status = status(core);
            return result;
        }
    };

    // ---- Push -----------------------------------------------------------
    loop {
        let due = {
            let conn = core.db.lock();
            match repo::list_due(&conn, &now_iso(), BATCH_SIZE) {
                Ok(rows) => rows,
                Err(_) => break,
            }
        };
        if due.is_empty() {
            break;
        }
        let events: Vec<CloudPushItem> = due
            .iter()
            .map(|row| CloudPushItem {
                event_id: row.event_id.clone(),
                entity_type: row.entity_type.clone(),
                entity_id: row.entity_id.clone(),
                operation: row.operation.clone(),
                payload: serde_json::from_str(&row.payload).unwrap_or(serde_json::Value::Null),
                client_updated_at: row.client_updated_at.clone(),
            })
            .collect();
        let body = PushBody {
            device_id: &device,
            events,
        };
        let mut response = api_post::<PushResponse>(&server_url, "/v1/sync/push", Some(&token), &body);
        if let Err(e) = &response {
            if e.is_unauthorized() {
                match refresh_access_token(core, &server_url) {
                    Ok(t) => {
                        token = t;
                        response = api_post::<PushResponse>(&server_url, "/v1/sync/push", Some(&token), &body);
                    }
                    Err(refresh_err) => response = Err(refresh_err),
                }
            }
        }
        match response {
            Ok(push) => {
                let ack_by_id: std::collections::HashMap<&str, &CloudEventAck> =
                    push.acks.iter().map(|a| (a.event_id.as_str(), a)).collect();
                let now = now_iso();
                let mut progressed = 0usize;
                {
                    let mut conn = core.db.lock();
                    for row in &due {
                        match ack_by_id.get(row.event_id.as_str()) {
                            Some(ack) if ack.status == "accepted" || ack.status == "duplicate" => {
                                if repo::mark_synced(&conn, &row.event_id, ack.server_sequence).unwrap_or(false) {
                                    result.pushed += 1;
                                    progressed += 1;
                                }
                            }
                            Some(ack) if ack.conflict => {
                                if repo::mark_conflict(
                                    &conn,
                                    &row.event_id,
                                    ack.server_sequence,
                                    "Superseded by a newer version of this item on another device. Local copy kept.",
                                )
                                .unwrap_or(false)
                                {
                                    result.conflicts += 1;
                                    progressed += 1;
                                }
                            }
                            Some(_) => {
                                // Rejected by the server: keep it pending with backoff.
                                let delay = backoff_seconds(row.attempts) + jitter();
                                let _ = repo::mark_attempt_failed(
                                    &conn,
                                    &row.event_id,
                                    "Cloud server rejected this item.",
                                    &repo::retry_at(delay),
                                );
                            }
                            None => {
                                // No acknowledgement -> not confirmed -> stays pending.
                                let delay = backoff_seconds(row.attempts) + jitter();
                                let _ = repo::mark_attempt_failed(
                                    &conn,
                                    &row.event_id,
                                    "Cloud server did not confirm this item.",
                                    &repo::retry_at(delay),
                                );
                            }
                        }
                    }
                    let _ = now;
                }
                if progressed == 0 {
                    break;
                }
            }
            Err(e) => {
                let message = if e.is_unauthorized() {
                    let _ = clear_tokens(core);
                    "Cloud session expired. Sign in again. Local security is unaffected.".to_string()
                } else {
                    e.message()
                };
                {
                    let conn = core.db.lock();
                    for row in &due {
                        let delay = backoff_seconds(row.attempts) + jitter();
                        let _ = repo::mark_attempt_failed(&conn, &row.event_id, &message, &repo::retry_at(delay));
                    }
                }
                record_network_failure(core, &message);
                result.status = status(core);
                return result;
            }
        }
    }

    // ---- Pull -----------------------------------------------------------
    loop {
        let cursor = {
            let conn = core.db.lock();
            repo::get_i64(&conn, PULL_CURSOR_KEY, 0)
        };
        let body = PullBody {
            device_id: &device,
            after_sequence: cursor,
            limit: PULL_LIMIT,
        };
        let mut response = api_post::<PullResponse>(&server_url, "/v1/sync/pull", Some(&token), &body);
        if let Err(e) = &response {
            if e.is_unauthorized() {
                match refresh_access_token(core, &server_url) {
                    Ok(t) => {
                        token = t;
                        response = api_post::<PullResponse>(&server_url, "/v1/sync/pull", Some(&token), &body);
                    }
                    Err(refresh_err) => response = Err(refresh_err),
                }
            }
        }
        match response {
            Ok(pull) => {
                let mut new_cursor = cursor;
                {
                    let conn = core.db.lock();
                    for item in &pull.items {
                        if repo::insert_inbox(&conn, item).unwrap_or(false) {
                            result.pulled += 1;
                        }
                        if item.server_sequence > new_cursor {
                            new_cursor = item.server_sequence;
                        }
                    }
                    if pull.next_sequence > new_cursor {
                        new_cursor = pull.next_sequence;
                    }
                    let _ = repo::set_i64(&conn, PULL_CURSOR_KEY, new_cursor);
                }
                if !pull.has_more || pull.items.is_empty() || new_cursor <= cursor {
                    break;
                }
            }
            Err(e) => {
                let message = if e.is_unauthorized() {
                    let _ = clear_tokens(core);
                    "Cloud session expired. Sign in again. Local security is unaffected.".to_string()
                } else {
                    e.message()
                };
                record_network_failure(core, &message);
                result.status = status(core);
                return result;
            }
        }
    }

    // ---- Success --------------------------------------------------------
    {
        let conn = core.db.lock();
        let _ = repo::set_bool(&conn, ONLINE_KEY, true);
        let _ = repo::set_raw(&conn, LAST_SYNC_KEY, &now_iso());
        let _ = repo::delete_raw(&conn, LAST_ERROR_KEY);
        let _ = repo::delete_raw(&conn, BACKOFF_KEY);
        let _ = repo::set_i64(&conn, FAILURES_KEY, 0);
    }
    result.status = status(core);
    result
}

/// Seconds until the next automatic sync attempt is allowed (0 = now).
pub fn backoff_remaining_seconds(core: &Core) -> i64 {
    let conn = core.db.lock();
    match setting(&conn, BACKOFF_KEY) {
        Some(until) => {
            let s = crate::util::seconds_until(&until);
            s.max(0)
        }
        None => 0,
    }
}

/// Recent pending queue rows for the cloud status dialog.
pub fn list_queue(core: &Core, limit: i64) -> AppResult<Vec<SyncQueueRow>> {
    let conn = core.db.lock();
    repo::list_all(&conn, limit.clamp(1, 200))
}

/// Events pulled from other devices (informational inbox).
pub fn list_inbox(core: &Core, limit: i64) -> AppResult<Vec<CloudInboxItem>> {
    let conn = core.db.lock();
    repo::list_inbox(&conn, limit.clamp(1, 200))
}

/// How long ago the last sync attempt happened (used by the UI indicator).
pub fn last_attempt_age_seconds(core: &Core) -> Option<i64> {
    let conn = core.db.lock();
    setting(&conn, LAST_ATTEMPT_KEY).map(|ts| seconds_since(&ts))
}
