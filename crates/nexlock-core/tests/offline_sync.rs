//! Offline-first and cloud-sync tests.
//!
//! These tests run against a small in-process HTTP server (no external
//! network, no Neon) that speaks the same JSON protocol as `NEXLOCK/cloud`.
//! They verify that local security never depends on the cloud, that queueing
//! only happens when cloud sync is enabled, that events are only marked synced
//! after an explicit acknowledgement, and that failures back off and retry.

mod common;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use common::*;
use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::errors::AppError;
use nexlock_core::services::{authentication_service, cloud_sync_service as cloud, monitoring_service, protection_service};
use nexlock_core::Core;
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// In-process mock cloud server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    auth: Option<String>,
    body: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PushMode {
    Accept,
    Conflict,
    Duplicate,
    MissingAck,
}

struct MockState {
    users: HashMap<String, String>,
    access_tokens: HashSet<String>,
    refresh_tokens: HashSet<String>,
    counter: u64,
    sequence: i64,
    requests: Vec<Recorded>,
    push_mode: PushMode,
    push_fail_remaining: u32,
    push_unauthorized_always: bool,
    pull_status: Option<u16>,
    refresh_fail: bool,
    pull_items: Vec<Value>,
    pull_next_sequence: Option<i64>,
    pull_has_more: bool,
}

impl MockState {
    fn new() -> MockState {
        MockState {
            users: HashMap::new(),
            access_tokens: HashSet::new(),
            refresh_tokens: HashSet::new(),
            counter: 0,
            sequence: 0,
            requests: Vec::new(),
            push_mode: PushMode::Accept,
            push_fail_remaining: 0,
            push_unauthorized_always: false,
            pull_status: None,
            refresh_fail: false,
            pull_items: Vec::new(),
            pull_next_sequence: None,
            pull_has_more: false,
        }
    }

    fn issue_tokens(&mut self, email: &str) -> (String, String) {
        self.counter += 1;
        let access = format!("access-{}", self.counter);
        let refresh = format!("refresh-{}", self.counter);
        self.access_tokens.insert(access.clone());
        self.refresh_tokens.insert(refresh.clone());
        let _ = email;
        (access, refresh)
    }

    fn bearer_ok(&self, auth: Option<&str>) -> bool {
        if self.push_unauthorized_always {
            return false;
        }
        match auth.and_then(|h| h.strip_prefix("Bearer ")) {
            Some(token) => self.access_tokens.contains(token),
            None => false,
        }
    }
}

struct MockCloud {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockCloud {
    fn start() -> MockCloud {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock cloud");
        let addr = listener.local_addr().expect("local addr");
        let mut mock = MockCloud {
            addr,
            state: Arc::new(Mutex::new(MockState::new())),
            shutdown: Arc::new(AtomicBool::new(false)),
            handle: None,
        };
        mock.spawn(listener);
        mock
    }

    fn spawn(&mut self, listener: TcpListener) {
        let state = self.state.clone();
        let shutdown = self.shutdown.clone();
        self.shutdown.store(false, Ordering::SeqCst);
        self.handle = Some(std::thread::spawn(move || serve(listener, state, shutdown)));
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stop accepting connections (simulates the cloud being unreachable).
    fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Wake the accept loop so the thread notices the shutdown flag.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Bring the same mock (same address and state) back up.
    fn restart(&mut self) {
        let mut last_err = None;
        for _ in 0..40 {
            match TcpListener::bind(self.addr) {
                Ok(listener) => {
                    self.spawn(listener);
                    return;
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        panic!("could not re-bind mock cloud: {:?}", last_err);
    }

    fn requests(&self) -> Vec<Recorded> {
        self.state.lock().unwrap().requests.clone()
    }

    fn requests_to(&self, path: &str) -> Vec<Recorded> {
        self.requests().into_iter().filter(|r| r.path == path).collect()
    }

    fn push_requests(&self) -> Vec<Recorded> {
        self.requests_to("/v1/sync/push")
    }

    fn pull_requests(&self) -> Vec<Recorded> {
        self.requests_to("/v1/sync/pull")
    }

    fn set_push_mode(&self, mode: PushMode) {
        self.state.lock().unwrap().push_mode = mode;
    }

    fn fail_pushes(&self, count: u32) {
        self.state.lock().unwrap().push_fail_remaining = count;
    }

    fn set_push_unauthorized(&self, value: bool) {
        self.state.lock().unwrap().push_unauthorized_always = value;
    }

    fn set_refresh_fail(&self, value: bool) {
        self.state.lock().unwrap().refresh_fail = value;
    }

    fn set_pull_status(&self, status: Option<u16>) {
        self.state.lock().unwrap().pull_status = status;
    }

    fn revoke_access_tokens(&self) {
        self.state.lock().unwrap().access_tokens.clear();
    }

    fn set_pull_items(&self, items: Vec<Value>, next_sequence: i64, has_more: bool) {
        let mut st = self.state.lock().unwrap();
        st.pull_items = items;
        st.pull_next_sequence = Some(next_sequence);
        st.pull_has_more = has_more;
    }
}

impl Drop for MockCloud {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.stop();
        }
    }
}

fn serve(listener: TcpListener, state: Arc<Mutex<MockState>>, shutdown: Arc<AtomicBool>) {
    listener.set_nonblocking(true).expect("nonblocking listener");
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                handle_connection(stream, &state);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle_connection(stream: TcpStream, state: &Arc<Mutex<MockState>>) {
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut content_length = 0usize;
    let mut auth: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            if key == "content-length" {
                content_length = value.parse().unwrap_or(0);
            } else if key == "authorization" {
                auth = Some(value.to_string());
            }
        }
    }
    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body_bytes).is_err() {
        return;
    }
    let body: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);

    let (status, response) = {
        let mut st = state.lock().unwrap();
        st.requests.push(Recorded {
            method,
            path: path.clone(),
            auth: auth.clone(),
            body: body.clone(),
        });
        route(&mut st, &path, auth.as_deref(), &body)
    };

    let payload = serde_json::to_string(&response).unwrap_or_else(|_| "{}".to_string());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let _ = write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let _ = writer.flush();
}

fn route(st: &mut MockState, path: &str, auth: Option<&str>, body: &Value) -> (u16, Value) {
    match path {
        "/v1/auth/register" => {
            let email = body["email"].as_str().unwrap_or("").to_lowercase();
            let password = body["password"].as_str().unwrap_or("").to_string();
            if email.is_empty() || password.len() < 8 {
                return (400, json!({ "error": "invalid credentials" }));
            }
            if st.users.contains_key(&email) {
                return (409, json!({ "error": "An account with that email already exists." }));
            }
            st.users.insert(email.clone(), password);
            let (access, refresh) = st.issue_tokens(&email);
            (
                200,
                json!({
                    "userId": format!("cloud-user-{email}"),
                    "email": email,
                    "accessToken": access,
                    "refreshToken": refresh,
                    "expiresInSeconds": 3600
                }),
            )
        }
        "/v1/auth/login" => {
            let email = body["email"].as_str().unwrap_or("").to_lowercase();
            let password = body["password"].as_str().unwrap_or("");
            match st.users.get(&email) {
                Some(stored) if stored == password => {
                    let (access, refresh) = st.issue_tokens(&email);
                    (
                        200,
                        json!({
                            "userId": format!("cloud-user-{email}"),
                            "email": email,
                            "accessToken": access,
                            "refreshToken": refresh,
                            "expiresInSeconds": 3600
                        }),
                    )
                }
                _ => (401, json!({ "error": "Incorrect email or password." })),
            }
        }
        "/v1/auth/refresh" => {
            if st.refresh_fail {
                return (401, json!({ "error": "Refresh token revoked." }));
            }
            let token = body["refreshToken"].as_str().unwrap_or("").to_string();
            if !st.refresh_tokens.contains(&token) {
                return (401, json!({ "error": "Invalid refresh token." }));
            }
            st.counter += 1;
            let access = format!("access-{}", st.counter);
            st.access_tokens.insert(access.clone());
            (200, json!({ "accessToken": access, "expiresInSeconds": 3600 }))
        }
        "/v1/sync/push" => {
            if !st.bearer_ok(auth) {
                return (401, json!({ "error": "Invalid or expired access token." }));
            }
            if st.push_fail_remaining > 0 {
                st.push_fail_remaining -= 1;
                return (500, json!({ "error": "Simulated cloud outage." }));
            }
            let events = body["events"].as_array().cloned().unwrap_or_default();
            let mode = st.push_mode;
            let mut acks = Vec::new();
            for (index, event) in events.iter().enumerate() {
                let event_id = event["eventId"].as_str().unwrap_or("").to_string();
                match mode {
                    PushMode::Accept => {
                        st.sequence += 1;
                        acks.push(json!({
                            "eventId": event_id, "status": "accepted",
                            "serverSequence": st.sequence, "conflict": false,
                            "serverUpdatedAt": Value::Null
                        }));
                    }
                    PushMode::Duplicate => {
                        st.sequence += 1;
                        acks.push(json!({
                            "eventId": event_id, "status": "duplicate",
                            "serverSequence": st.sequence, "conflict": false,
                            "serverUpdatedAt": Value::Null
                        }));
                    }
                    PushMode::Conflict => {
                        acks.push(json!({
                            "eventId": event_id, "status": "conflict",
                            "serverSequence": st.sequence, "conflict": true,
                            "serverUpdatedAt": "2026-01-01T00:00:00Z"
                        }));
                    }
                    PushMode::MissingAck => {
                        if index == 0 {
                            st.sequence += 1;
                            acks.push(json!({
                                "eventId": event_id, "status": "accepted",
                                "serverSequence": st.sequence, "conflict": false,
                                "serverUpdatedAt": Value::Null
                            }));
                        }
                    }
                }
            }
            (200, json!({ "acks": acks }))
        }
        "/v1/sync/pull" => {
            if !st.bearer_ok(auth) {
                return (401, json!({ "error": "Invalid or expired access token." }));
            }
            if let Some(code) = st.pull_status {
                return (code, json!({ "error": "Simulated pull failure." }));
            }
            let next_sequence = st.pull_next_sequence.unwrap_or(st.sequence);
            (
                200,
                json!({
                    "items": st.pull_items,
                    "nextSequence": next_sequence,
                    "hasMore": st.pull_has_more
                }),
            )
        }
        _ => (404, json!({ "error": "not found" })),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const CLOUD_EMAIL: &str = "cloud@example.com";
const CLOUD_PASSWORD: &str = "Cl0ud-Sync!Pass-2026";

fn cloud_creds(url: &str) -> CloudCredentials {
    CloudCredentials {
        email: CLOUD_EMAIL.into(),
        password: CLOUD_PASSWORD.into(),
        server_url: Some(url.to_string()),
    }
}

/// Register on the mock cloud and sign in (which backfills the queue).
fn sign_in_to_mock(core: &Core) -> (MockCloud, CloudSignInResult) {
    let mock = MockCloud::start();
    let result = cloud::register(core, &cloud_creds(&mock.url())).expect("register on mock cloud");
    (mock, result)
}

fn sample_exe(dir: &std::path::Path) -> String {
    let src = std::env::current_exe().expect("current test exe");
    let dest = dir.join("sync-sample.exe");
    std::fs::copy(&src, &dest).expect("copy test exe");
    dest.to_string_lossy().to_string()
}

fn add_sample_app(core: &Core, uid: i64, exe: &str) -> ProtectedApp {
    protection_service::add_app(
        core,
        uid,
        &AddAppInput {
            exe_path: exe.to_string(),
            name: Some("Sync Sample".into()),
            category: Some("Utilities".into()),
            source: Some("manual".into()),
            publisher: None,
        },
    )
    .expect("add sample app")
}

fn queue_rows(core: &Core) -> Vec<SyncQueueRow> {
    let conn = core.db.lock();
    repo::list_all(&conn, 500).expect("queue rows")
}

fn due_rows(core: &Core) -> Vec<SyncQueueRow> {
    let conn = core.db.lock();
    repo::list_due(&conn, &nexlock_core::util::now_iso(), 500).expect("due rows")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn server_url_validation_and_disabled_defaults() {
    let (core, _mailbox) = test_core();
    let st = cloud::status(&core);
    assert!(!st.enabled);
    assert!(!st.signed_in);
    assert_eq!(st.state, "disabled");
    assert_eq!(st.pending_events, 0);

    assert!(cloud::set_server_url(&core, "ftp://example.com").is_err());
    assert!(cloud::set_server_url(&core, "not a url").is_err());
    assert!(cloud::set_server_url(&core, "https://example.com?token=1").is_err());
    assert!(cloud::set_server_url(&core, "https://example.com#frag").is_err());
    assert!(cloud::set_server_url(&core, "   ").is_err());

    let st = cloud::set_server_url(&core, "http://127.0.0.1:8787/").expect("valid url");
    assert_eq!(st.server_url.as_deref(), Some("http://127.0.0.1:8787"));
    assert!(!st.enabled, "setting a URL must not enable cloud sync");
    assert_eq!(st.state, "disabled");
}

#[test]
fn queueing_only_happens_when_cloud_sync_is_enabled() {
    let (core, _mailbox, uid) = verified_account();
    let dir = tempfile::tempdir().unwrap();
    let exe = sample_exe(dir.path());

    // Cloud sync is disabled by default: local mutations must not queue anything.
    assert!(!repo::get_bool(&core.db.lock(), "cloud_enabled", false));
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let app = add_sample_app(&core, uid, &exe);
    protection_service::set_app_enabled(&core, uid, app.id, false, Some(&reauth_password(TEST_PASSWORD))).unwrap();
    assert!(queue_rows(&core).is_empty(), "no queue rows while cloud sync is disabled");
    assert_eq!(repo::counts(&core.db.lock()).unwrap(), (0, 0, 0, 0));

    // Enabling cloud sync makes subsequent local mutations queue inside the same DB.
    repo::set_bool(&core.db.lock(), "cloud_enabled", true).unwrap();
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    protection_service::set_app_enabled(&core, uid, app.id, true, None).unwrap();
    protection_service::pause_protection(&core, uid, &reauth_password(TEST_PASSWORD)).unwrap();

    let rows = queue_rows(&core);
    assert!(rows.len() >= 3, "expected login + app enable + pause events, got {}", rows.len());
    assert!(rows.iter().all(|r| r.status == "pending" && r.attempts == 0));
    let ids: HashSet<&str> = rows.iter().map(|r| r.event_id.as_str()).collect();
    assert_eq!(ids.len(), rows.len(), "event IDs must be unique");
    for id in &ids {
        uuid::Uuid::parse_str(id).expect("event_id must be a UUID");
    }
    assert!(rows.iter().any(|r| r.entity_type == "protected_app" && r.operation == "update"));
    assert!(rows.iter().any(|r| r.entity_type == "security_event"));
    // Queueing alone never contacts the network.
    assert!(cloud::status(&core).last_attempt_at.is_none());
}

#[test]
fn sign_in_backfills_queue_and_only_server_acks_mark_events_synced() {
    let (core, _mailbox, _uid) = verified_account();
    let local_events: i64 = core
        .db
        .lock()
        .query_row("SELECT COUNT(*) FROM security_events", [], |r| r.get(0))
        .unwrap();
    assert!(local_events >= 2, "registration and verification events exist before cloud sign-in");

    let (mock, signin) = sign_in_to_mock(&core);
    assert!(signin.status.enabled);
    assert!(signin.status.signed_in);
    assert_eq!(signin.status.email.as_deref(), Some(CLOUD_EMAIL));
    assert_eq!(signin.status.server_url.as_deref(), Some(mock.url().as_str()));
    assert_eq!(signin.status.state, "pending");
    assert_eq!(signin.status.synced_events, 0, "nothing is synced before an acknowledgement");
    // Backfilled local events + account_settings + the cloud_sign_in event itself.
    assert_eq!(signin.status.pending_events, local_events + 2);

    let queued = queue_rows(&core);
    assert_eq!(queued.len() as i64, local_events + 2);
    assert!(queued.iter().any(|r| r.entity_type == "account_settings"));
    assert!(queued.iter().any(|r| r.entity_type == "security_event"));
    assert!(queued.iter().all(|r| r.status == "pending" && r.server_sequence.is_none()));

    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, local_events + 2);
    assert_eq!(run.status.pending_events, 0);
    assert_eq!(run.status.synced_events, local_events + 2);
    assert_eq!(run.status.state, "synced");
    assert!(run.status.online);
    assert!(run.status.last_sync_at.is_some());
    assert!(run.status.last_error.is_none());

    let rows = queue_rows(&core);
    assert!(rows.iter().all(|r| r.status == "synced" && r.server_sequence.is_some() && r.synced_at.is_some()));
    let sequences: HashSet<i64> = rows.iter().filter_map(|r| r.server_sequence).collect();
    assert_eq!(sequences.len(), rows.len(), "each accepted event got its own server sequence");

    // The server saw every queued event with a bearer token, and the client pulled afterwards.
    let pushes = mock.push_requests();
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0].body["events"].as_array().unwrap().len(), rows.len());
    assert!(pushes[0].auth.as_deref().unwrap().starts_with("Bearer access-"));
    assert_eq!(mock.pull_requests().len(), 1);

    // A later local change is queued immediately and pushed on the next sync.
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let st = cloud::status(&core);
    assert_eq!(st.pending_events, 1);
    assert_eq!(st.state, "pending");
    let run2 = cloud::sync_now(&core, false);
    assert_eq!(run2.pushed, 1);
    assert_eq!(run2.status.pending_events, 0);
    assert_eq!(run2.status.synced_events, local_events + 3);
    assert_eq!(mock.push_requests().len(), 2);
}

#[test]
fn local_security_works_while_cloud_is_unreachable_and_queue_recovers() {
    let (core, _mailbox, uid) = verified_account();
    let dir = tempfile::tempdir().unwrap();
    let exe = sample_exe(dir.path());
    let mut mock = sign_in_to_mock(&core).0;
    cloud::sync_now(&core, false);
    assert_eq!(cloud::status(&core).pending_events, 0);
    let baseline_synced = cloud::status(&core).synced_events;
    assert!(baseline_synced >= 2);

    // Take the cloud down.
    mock.stop();

    // A local change queues normally even though the server is unreachable.
    // Adding an app queues two events: the app itself and the security event.
    let app = add_sample_app(&core, uid, &exe);
    assert_eq!(cloud::status(&core).pending_events, 2);
    let requests_while_down = mock.requests().len();

    // Sync attempt fails softly: no error, status reflects offline, events stay pending.
    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, 0);
    assert_eq!(run.pulled, 0);
    assert!(!run.status.online);
    assert_eq!(run.status.state, "offline");
    assert!(run.status.last_error.as_deref().unwrap().contains("unreachable"));
    assert_eq!(run.status.pending_events, 2);
    assert_eq!(run.status.failed_events, 2);
    assert_eq!(run.status.synced_events, baseline_synced);
    assert_eq!(mock.requests().len(), requests_while_down, "no request can reach a stopped server");

    let pending = repo::list_pending(&core.db.lock(), 50).unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|r| r.status == "pending" && r.attempts == 1));
    assert!(pending.iter().all(|r| r.next_attempt_at.is_some() && r.last_error.is_some()));
    assert!(pending[0].last_error.as_deref().unwrap().contains("unreachable"));
    assert!(due_rows(&core).is_empty(), "failed events must not be due before their retry time");
    let backoff = cloud::backoff_remaining_seconds(&core);
    assert!(backoff > 0 && backoff <= 3600 + 6, "unexpected backoff: {backoff}");

    // Non-forced sync respects the backoff and does not keep hammering the server.
    let attempts_before = cloud::status(&core).last_attempt_at.clone();
    let second = cloud::sync_now(&core, false);
    assert_eq!(second.pushed, 0);
    assert_eq!(cloud::status(&core).last_attempt_at, attempts_before);
    let pending = repo::list_pending(&core.db.lock(), 50).unwrap();
    assert!(pending.iter().all(|r| r.attempts == 1), "no retry attempted during backoff");

    // Local security keeps working fully offline: unlock, disable/enable app, pause, logs.
    let login = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").expect("offline unlock");
    assert!(login.email_verified);
    protection_service::set_app_enabled(&core, uid, app.id, false, Some(&reauth_password(TEST_PASSWORD)))
        .expect("offline app disable");
    protection_service::set_app_enabled(&core, uid, app.id, true, None).expect("offline app enable");
    protection_service::pause_protection(&core, uid, &reauth_password(TEST_PASSWORD)).expect("offline pause");
    protection_service::resume_protection(&core, uid).expect("offline resume");
    let page = monitoring_service::list_events(
        &core,
        &EventFilter { search: None, event_types: None, severity: None, from: None, to: None, limit: Some(100), offset: Some(0) },
    )
    .unwrap();
    assert!(page.items.iter().any(|e| e.event_type == "protection_paused"));
    let queued_offline = cloud::status(&core).pending_events;
    assert!(queued_offline >= 6, "offline mutations keep queueing, got {queued_offline}");
    assert_eq!(
        cloud::status(&core).synced_events,
        baseline_synced,
        "nothing was marked synced while offline"
    );

    // Cloud comes back: an explicit "Sync now" ignores backoff and pushes everything.
    mock.restart();
    let recovered = cloud::sync_now(&core, true);
    assert_eq!(recovered.pushed, queued_offline);
    assert_eq!(recovered.status.pending_events, 0);
    assert_eq!(recovered.status.failed_events, 0);
    assert_eq!(recovered.status.synced_events, baseline_synced + queued_offline);
    assert!(recovered.status.online);
    assert!(recovered.status.last_error.is_none());
    assert_eq!(recovered.status.state, "synced");
    assert_eq!(cloud::backoff_remaining_seconds(&core), 0);
    assert!(queue_rows(&core).iter().all(|r| r.status == "synced"));
}

#[test]
fn http_500_keeps_events_pending_with_backoff_then_forced_sync_succeeds() {
    let (core, _mailbox, _uid) = verified_account();
    let (mock, _signin) = sign_in_to_mock(&core);
    let baseline = cloud::sync_now(&core, false);
    assert_eq!(baseline.status.pending_events, 0);

    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    mock.fail_pushes(1);

    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, 0);
    assert_eq!(run.status.pending_events, 1, "HTTP 500 must never mark an event synced");
    assert_eq!(run.status.synced_events, baseline.status.synced_events);
    assert_eq!(run.status.failed_events, 1);
    assert!(!run.status.online);
    assert_eq!(run.status.state, "offline");
    assert!(run.status.last_error.as_deref().unwrap().contains("Simulated cloud outage"));
    assert!(cloud::backoff_remaining_seconds(&core) > 0);

    let rows = repo::list_pending(&core.db.lock(), 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "pending");
    assert_eq!(rows[0].attempts, 1);
    assert!(rows[0].next_attempt_at.is_some());
    assert!(rows[0].last_error.as_deref().unwrap().contains("Simulated cloud outage"));
    assert!(rows[0].synced_at.is_none());

    // Backoff blocks automatic retries.
    let pushes_after_failure = mock.push_requests().len();
    let blocked = cloud::sync_now(&core, false);
    assert_eq!(blocked.pushed, 0);
    assert_eq!(mock.push_requests().len(), pushes_after_failure, "backoff must prevent an immediate retry");
    assert_eq!(blocked.status.pending_events, 1);

    // A manual "Sync now" (force) retries immediately and succeeds; the mock
    // fails only the first push, so this attempt is accepted.
    let forced = cloud::sync_now(&core, true);
    assert_eq!(forced.pushed, 1);
    assert_eq!(forced.status.pending_events, 0);
    assert_eq!(forced.status.failed_events, 0);
    assert!(forced.status.online);
    assert!(forced.status.last_error.is_none());
    assert_eq!(forced.status.state, "synced");
    assert_eq!(cloud::backoff_remaining_seconds(&core), 0);
    assert_eq!(mock.push_requests().len(), pushes_after_failure + 1);

    let rows = queue_rows(&core);
    let row = rows.iter().find(|r| r.last_attempt_at.is_some() && r.status == "synced" && r.attempts == 0).unwrap_or_else(|| {
        // After a successful retry the failure error is cleared and the row is synced.
        rows.iter().find(|r| r.status == "synced" && r.server_sequence.is_some()).unwrap()
    });
    assert_eq!(row.status, "synced");
    assert!(row.last_error.is_none());
    assert!(row.synced_at.is_some());
}

#[test]
fn missing_ack_keeps_event_pending_and_duplicate_and_conflict_are_handled() {
    let (core, _mailbox, _uid) = verified_account();
    let (mock, _signin) = sign_in_to_mock(&core);
    cloud::sync_now(&core, false);

    // Enqueue two events; the server acknowledges only the first one.
    {
        let conn = core.db.lock();
        repo::enqueue(&conn, "security_event", "101", "create", json!({ "n": 1 })).unwrap();
        repo::enqueue(&conn, "security_event", "102", "create", json!({ "n": 2 })).unwrap();
    }
    mock.set_push_mode(PushMode::MissingAck);
    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, 1);
    assert_eq!(run.status.pending_events, 1);

    let rows = cloud::list_queue(&core, 500).unwrap();
    let pending: Vec<&SyncQueueRow> = rows.iter().filter(|r| r.status == "pending").collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].attempts, 1);
    assert!(pending[0].last_error.as_deref().unwrap().contains("did not confirm"));
    assert!(pending[0].synced_at.is_none());
    let synced_count = rows.iter().filter(|r| r.status == "synced").count();
    assert_eq!(synced_count as i64, run.status.synced_events);
    let unconfirmed_id = pending[0].event_id.clone();

    // Retry (forced, past backoff); a "duplicate" ack from the server is still a confirmation.
    mock.set_push_mode(PushMode::Duplicate);
    let run = cloud::sync_now(&core, true);
    assert_eq!(run.pushed, 1);
    assert_eq!(run.status.pending_events, 0);
    let dup_row = cloud::list_queue(&core, 500)
        .unwrap()
        .into_iter()
        .find(|r| r.event_id == unconfirmed_id)
        .expect("row is kept");
    assert_eq!(dup_row.status, "synced");
    assert!(dup_row.server_sequence.is_some());

    // A conflict is flagged and kept (never silently overwritten or deleted).
    {
        let conn = core.db.lock();
        repo::enqueue(&conn, "protected_app", "9", "update", json!({ "enabled": false })).unwrap();
    }
    let total_before_conflict = cloud::list_queue(&core, 500).unwrap().len();
    mock.set_push_mode(PushMode::Conflict);
    let run = cloud::sync_now(&core, false);
    assert_eq!(run.conflicts, 1);
    assert_eq!(run.pushed, 0);
    assert_eq!(run.status.pending_events, 0);
    let rows = cloud::list_queue(&core, 500).unwrap();
    assert_eq!(rows.len(), total_before_conflict, "conflict rows must not be discarded");
    let conflict = rows.iter().find(|r| r.status == "conflict").expect("conflict row kept");
    assert!(conflict.last_error.as_deref().unwrap().contains("Superseded"));
    assert!(conflict.synced_at.is_none());
    assert!(conflict.event_id.parse::<uuid::Uuid>().is_ok());
    assert_eq!(conflict.entity_type, "protected_app");
    assert_eq!(conflict.operation, "update");
}

#[test]
fn pulled_events_land_in_inbox_advance_cursor_and_never_change_local_config() {
    let (core, _mailbox, uid) = verified_account();
    let dir = tempfile::tempdir().unwrap();
    let exe = sample_exe(dir.path());
    let (mock, _signin) = sign_in_to_mock(&core);
    cloud::sync_now(&core, false);

    let app = add_sample_app(&core, uid, &exe);
    let baseline = cloud::sync_now(&core, false);
    assert_eq!(baseline.status.pending_events, 0);
    let cursor = repo::get_i64(&core.db.lock(), "cloud_pull_cursor", 0);
    assert!(cursor >= 1, "cursor should have advanced from the baseline pull");

    // Remote events, including one that would delete the local app and one that
    // would point at a different executable if it were applied automatically.
    let remote = vec![
        json!({
            "eventId": "remote-evt-1", "entityType": "protected_app",
            "entityId": app.id.to_string(), "operation": "delete",
            "payload": { "enabled": false, "exePath": "C:\\Windows\\System32\\calc.exe" },
            "clientUpdatedAt": "2026-01-02T00:00:00Z", "serverSequence": cursor + 1
        }),
        json!({
            "eventId": "remote-evt-2", "entityType": "security_event",
            "entityId": "9999", "operation": "create",
            "payload": { "eventType": "remote_note", "description": "from another device" },
            "clientUpdatedAt": "2026-01-02T00:00:01Z", "serverSequence": cursor + 2
        }),
    ];
    mock.set_pull_items(remote, cursor + 2, false);

    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pulled, 2);
    assert_eq!(run.status.pending_events, 0);
    assert_eq!(run.status.state, "synced");

    // Inbox contains the pulled items (informational only).
    let inbox = cloud::list_inbox(&core, 50).unwrap();
    assert_eq!(inbox.len(), 2);
    assert_eq!(inbox[0].event_id, "remote-evt-2");
    assert_eq!(inbox[0].server_sequence, cursor + 2);
    assert_eq!(inbox[1].event_id, "remote-evt-1");
    assert_eq!(inbox[1].payload["enabled"], json!(false));

    // Fail-secure: local configuration is untouched by pulled events.
    let apps = protection_service::list_apps(&core, None).unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, app.id);
    assert!(apps[0].enabled, "remote delete/disable must not be applied automatically");
    assert_eq!(apps[0].exe_path, exe);
    let events = monitoring_service::list_events(
        &core,
        &EventFilter { search: Some("remote_note".into()), event_types: None, severity: None, from: None, to: None, limit: Some(20), offset: Some(0) },
    )
    .unwrap();
    assert!(events.items.is_empty(), "pulled security events must not be injected into the local log");

    // Cursor advanced and is sent as `afterSequence` on the next pull.
    assert_eq!(repo::get_i64(&core.db.lock(), "cloud_pull_cursor", 0), cursor + 2);
    let run2 = cloud::sync_now(&core, false);
    assert_eq!(run2.pulled, 0, "already-seen remote events are not counted twice");
    let pulls = mock.pull_requests();
    let last = pulls.last().unwrap();
    assert_eq!(last.body["afterSequence"].as_i64().unwrap(), cursor + 2);
    assert!(last.auth.as_deref().unwrap().starts_with("Bearer "));
    assert_eq!(cloud::list_inbox(&core, 50).unwrap().len(), 2);
}

#[test]
fn sign_out_keeps_queue_and_signing_in_again_pushes_it() {
    let (core, _mailbox, _uid) = verified_account();
    let (mock, _signin) = sign_in_to_mock(&core);
    cloud::sync_now(&core, false);

    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    assert_eq!(cloud::status(&core).pending_events, 1);

    let signed_out = cloud::sign_out(&core).expect("sign out");
    assert!(!signed_out.enabled);
    assert!(!signed_out.signed_in);
    assert_eq!(signed_out.state, "disabled");
    assert_eq!(signed_out.pending_events, 1, "signing out must keep pending events");
    let rows = queue_rows(&core);
    assert!(rows.iter().any(|r| r.status == "pending" && r.entity_type == "security_event"));

    // Signed out: sync does nothing and does not contact the server.
    let pushes_before = mock.push_requests().len();
    let noop = cloud::sync_now(&core, false);
    assert_eq!(noop.pushed, 0);
    assert_eq!(mock.push_requests().len(), pushes_before);
    assert_eq!(cloud::status(&core).pending_events, 1);

    // Local security continues while signed out. Because cloud sync is disabled
    // while signed out, new local changes are not queued (nothing is lost
    // locally; the security log still records them and sign-in backfills later).
    assert!(authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").is_ok());
    assert_eq!(cloud::status(&core).pending_events, 1);

    // Wrong password is reported without disturbing the queue.
    let err = cloud::sign_in(
        &core,
        &CloudCredentials { email: CLOUD_EMAIL.into(), password: "not-the-password".into(), server_url: Some(mock.url()) },
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Cloud(_)), "unexpected: {err:?}");
    assert!(err.to_string().to_lowercase().contains("incorrect"));
    assert_eq!(cloud::status(&core).pending_events, 1);
    assert!(!cloud::status(&core).signed_in);

    // Registering the same cloud email again is refused cleanly.
    let err = cloud::register(&core, &cloud_creds(&mock.url())).unwrap_err();
    assert!(matches!(err, AppError::Cloud(_)), "unexpected: {err:?}");
    assert!(err.to_string().to_lowercase().contains("already exists"));

    // Signing back in keeps the old queue and adds the sign-in bookkeeping events.
    let res = cloud::sign_in(&core, &cloud_creds(&mock.url())).expect("sign in again");
    assert!(res.status.enabled);
    assert!(res.status.signed_in);
    assert!(res.status.pending_events >= 4);
    let kept_ids: HashSet<String> = rows.iter().filter(|r| r.status == "pending").map(|r| r.event_id.clone()).collect();
    let now_ids: HashSet<String> = queue_rows(&core).iter().map(|r| r.event_id.clone()).collect();
    assert!(kept_ids.is_subset(&now_ids), "previously pending events must survive sign-out/sign-in");
    let pending_before_sync = cloud::status(&core).pending_events;
    assert!(pending_before_sync >= 4);

    let run = cloud::sync_now(&core, false);
    assert_eq!(run.status.pending_events, 0);
    assert_eq!(run.pushed, pending_before_sync);
    assert!(queue_rows(&core).iter().all(|r| r.status == "synced"));
}

#[test]
fn expired_access_token_refreshes_then_persistent_401_signs_out_and_keeps_queue() {
    let (core, _mailbox, _uid) = verified_account();
    let (mock, _signin) = sign_in_to_mock(&core);
    cloud::sync_now(&core, false);
    let baseline_synced = cloud::status(&core).synced_events;
    assert!(baseline_synced >= 2);
    let refresh_count = |mock: &MockCloud| mock.requests_to("/v1/auth/refresh").len();
    assert_eq!(refresh_count(&mock), 0);

    // 1. Locally expired access token -> refresh first, then push succeeds.
    repo::set_raw(&core.db.lock(), "cloud_access_expires_at", "2000-01-01T00:00:00Z").unwrap();
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, 1);
    assert_eq!(run.status.pending_events, 0);
    assert_eq!(run.status.synced_events, baseline_synced + 1);
    assert!(run.status.signed_in);
    assert_eq!(refresh_count(&mock), 1);

    // 2. Server rejects a locally-valid access token -> refresh once, retry push.
    mock.revoke_access_tokens();
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, 1);
    assert_eq!(run.status.pending_events, 0);
    assert_eq!(run.status.synced_events, baseline_synced + 2);
    assert!(run.status.signed_in);
    assert_eq!(refresh_count(&mock), 2);

    // 3. Refresh token is rejected too -> session cleared, pending event kept.
    mock.set_refresh_fail(true);
    mock.set_push_unauthorized(true);
    repo::set_raw(&core.db.lock(), "cloud_access_expires_at", "2000-01-01T00:00:00Z").unwrap();
    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    let run = cloud::sync_now(&core, false);
    assert_eq!(run.pushed, 0);
    assert!(!run.status.signed_in);
    assert!(!run.status.enabled);
    assert_eq!(run.status.state, "disabled");
    assert_eq!(run.status.pending_events, 1, "pending event must survive an expired cloud session");
    assert_eq!(run.status.synced_events, baseline_synced + 2);
    assert!(run.status.last_error.as_deref().unwrap().to_lowercase().contains("expired"));
    // Tokens are gone from settings.
    let conn = core.db.lock();
    assert!(repo::get_raw(&conn, "cloud_access_token_enc").unwrap().is_none());
    assert!(repo::get_raw(&conn, "cloud_refresh_token_enc").unwrap().is_none());
    drop(conn);

    // Local security still works after the cloud session expired, and because
    // cloud sync was switched off by the expiry, new local changes stop queueing
    // until the user signs in again (the pending event is still kept).
    assert!(authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").is_ok());
    let rows = queue_rows(&core);
    assert_eq!(rows.iter().filter(|r| r.status == "pending").count(), 1);
    assert!(rows.iter().any(|r| r.status == "pending" && r.entity_type == "security_event"));
}

#[test]
fn pull_http_error_is_retried_without_losing_pushed_state() {
    let (core, _mailbox, _uid) = verified_account();
    let (mock, _signin) = sign_in_to_mock(&core);
    cloud::sync_now(&core, false);
    let baseline_synced = cloud::status(&core).synced_events;

    let _ = authentication_service::login(&core, "password", TEST_PASSWORD, None, "test", "PC").unwrap();
    mock.set_pull_status(Some(500));
    let run = cloud::sync_now(&core, false);
    // The push phase succeeded and is acknowledged before the pull failed.
    assert_eq!(run.pushed, 1);
    assert_eq!(run.status.pending_events, 0);
    assert_eq!(run.status.synced_events, baseline_synced + 1);
    assert!(!run.status.online);
    assert!(run.status.last_error.as_deref().unwrap().contains("Simulated pull failure"));
    assert!(cloud::backoff_remaining_seconds(&core) > 0);
    assert!(queue_rows(&core).iter().all(|r| r.status == "synced" || r.attempts == 0));

    // Pull recovers on the next forced sync; no duplicate pushes happen.
    mock.set_pull_status(None);
    let pushes_before = mock.push_requests().len();
    let recovered = cloud::sync_now(&core, true);
    assert_eq!(recovered.pushed, 0);
    assert_eq!(mock.push_requests().len(), pushes_before, "already-synced events are not re-pushed");
    assert!(recovered.status.online);
    assert!(recovered.status.last_error.is_none());
    assert_eq!(recovered.status.state, "synced");
}

#[test]
fn register_validates_input_and_reports_unreachable_server() {
    let (core, _mailbox) = test_core();
    let short = CloudCredentials { email: CLOUD_EMAIL.into(), password: "short".into(), server_url: Some("http://127.0.0.1:9".into()) };
    let err = cloud::register(&core, &short).unwrap_err();
    assert!(matches!(err, AppError::Validation(_)), "unexpected: {err:?}");
    let bad_email = CloudCredentials { email: "not-an-email".into(), password: CLOUD_PASSWORD.into(), server_url: Some("http://127.0.0.1:9".into()) };
    let err = cloud::register(&core, &bad_email).unwrap_err();
    assert!(matches!(err, AppError::Validation(_)), "unexpected: {err:?}");
    let no_url = CloudCredentials { email: CLOUD_EMAIL.into(), password: CLOUD_PASSWORD.into(), server_url: None };
    let err = cloud::register(&core, &no_url).unwrap_err();
    assert!(matches!(err, AppError::Validation(_)), "unexpected: {err:?}");

    // Closed port: register fails with a cloud error and leaves the app signed out.
    let unreachable = CloudCredentials { email: CLOUD_EMAIL.into(), password: CLOUD_PASSWORD.into(), server_url: Some("http://127.0.0.1:9".into()) };
    let err = cloud::register(&core, &unreachable).unwrap_err();
    assert!(matches!(err, AppError::Cloud(_)), "unexpected: {err:?}");
    let st = cloud::status(&core);
    assert!(!st.enabled);
    assert!(!st.signed_in);
    assert_eq!(st.pending_events, 0);
}
