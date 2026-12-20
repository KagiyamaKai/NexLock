//! Live integration test against a running NEXLOCK cloud backend + Neon.
//!
//! Skipped unless `NEXLOCK_TEST_CLOUD_URL` is set to a reachable backend base
//! URL (for example `http://127.0.0.1:8787`). No credentials live in this file:
//! every run registers fresh, uniquely named cloud accounts.
//!
//! Run with:
//!   $env:NEXLOCK_TEST_CLOUD_URL = "http://127.0.0.1:8787"
//!   cargo test -p nexlock-core --test cloud_live -- --nocapture

mod common;

use common::*;
use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::services::{cloud_sync_service as cloud, protection_service};
use nexlock_core::Core;

fn cloud_url() -> Option<String> {
    std::env::var("NEXLOCK_TEST_CLOUD_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
}

fn unique_creds(url: &str, tag: &str) -> CloudCredentials {
    let tag = format!("{tag}-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    CloudCredentials {
        email: format!("nexlock-live-{tag}@example.com"),
        password: "L1ve-Sync!Pass-2026#ok".to_string(),
        server_url: Some(url.to_string()),
    }
}

fn sample_exe(dir: &std::path::Path) -> String {
    let src = std::env::current_exe().expect("current test exe");
    let dest = dir.join("live-sync-sample.exe");
    std::fs::copy(&src, &dest).expect("copy test exe");
    dest.to_string_lossy().to_string()
}

#[test]
fn live_cloud_register_push_pull_conflict_and_isolation() {
    let Some(url) = cloud_url() else {
        eprintln!("skipping live cloud test: NEXLOCK_TEST_CLOUD_URL is not set");
        return;
    };
    eprintln!("running live cloud test against {url}");

    // ---- Device A: register, queue local events, push them -----------------
    let (core_a, _mailbox_a, uid_a) = verified_account();
    let creds = unique_creds(&url, "a");

    // Invalid input is rejected before any network call.
    let mut short = creds.clone();
    short.password = "short".into();
    assert!(cloud::register(&core_a, &short).is_err());

    let reg = cloud::register(&core_a, &creds).expect("register on live cloud");
    assert!(reg.status.enabled && reg.status.signed_in);
    assert_eq!(reg.status.email.as_deref(), Some(creds.email.as_str()));
    assert_eq!(reg.status.state, "pending", "sign-in backfilled events");

    // Duplicate registration is rejected by the server (no panic, clear error).
    let (core_dup, _m2, _u2) = verified_account();
    let dup = cloud::register(&core_dup, &creds).unwrap_err();
    let dup_msg = dup.to_string().to_lowercase();
    assert!(dup_msg.contains("already exists"), "unexpected error: {dup_msg}");

    // A local mutation while signed in queues inside the same transaction.
    let dir_a = tempfile::tempdir().unwrap();
    let exe_a = sample_exe(dir_a.path());
    let app = protection_service::add_app(
        &core_a,
        uid_a,
        &AddAppInput {
            exe_path: exe_a.clone(),
            name: Some("Live Sync Sample".into()),
            category: Some("Utilities".into()),
            source: Some("manual".into()),
            publisher: None,
        },
    )
    .expect("add sample app on device A");
    assert!(repo::counts(&core_a.db.lock()).unwrap().0 >= 1, "pending events were queued");

    let run_a = cloud::sync_now(&core_a, true);
    assert!(run_a.pushed >= 2, "expected backfill + app events, pushed {}", run_a.pushed);
    assert_eq!(run_a.conflicts, 0);
    assert_eq!(run_a.status.pending_events, 0, "all acked events are marked synced");
    assert_eq!(run_a.status.state, "synced", "last error: {:?}", run_a.status.last_error);
    assert!(run_a.status.last_error.is_none());
    let synced_a = repo::list_all(&core_a.db.lock(), 500).unwrap();
    assert!(synced_a.iter().all(|r| r.status == "synced"));
    assert!(synced_a.iter().all(|r| r.server_sequence.unwrap_or(0) > 0));

    // A second forced sync is idempotent: nothing new to push.
    let run_a2 = cloud::sync_now(&core_a, true);
    assert_eq!(run_a2.pushed, 0);
    assert_eq!(run_a2.status.state, "synced");

    // ---- Device B: sign in to the same cloud account, pull, no auto-apply --
    let (core_b, _mailbox_b, _uid_b) = verified_account();
    let mut creds_b = creds.clone();
    creds_b.password = "definitely-wrong".into();
    let bad = cloud::sign_in(&core_b, &creds_b).unwrap_err();
    let bad_msg = bad.to_string().to_lowercase();
    assert!(
        bad_msg.contains("incorrect") || bad_msg.contains("invalid"),
        "unexpected wrong-password error: {bad_msg}"
    );

    let signin_b = cloud::sign_in(&core_b, &creds).expect("sign in on live cloud from device B");
    assert!(signin_b.status.signed_in);
    assert_eq!(signin_b.status.email.as_deref(), Some(creds.email.as_str()));

    let run_b = cloud::sync_now(&core_b, true);
    assert_eq!(run_b.status.state, "synced", "last error: {:?}", run_b.status.last_error);
    assert!(run_b.pulled >= 1, "device B should pull device A's events, got {}", run_b.pulled);

    let app_event_ids: Vec<String> = {
        let conn = core_a.db.lock();
        let mut stmt = conn
            .prepare("SELECT event_id FROM sync_events WHERE entity_type = 'protected_app' AND entity_id = ?1")
            .unwrap();
        let rows = stmt
            .query_map([app.id.to_string()], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    };
    assert!(!app_event_ids.is_empty());

    let inbox_b = cloud::list_inbox(&core_b, 500).unwrap();
    assert!(
        inbox_b.iter().any(|i| app_event_ids.contains(&i.event_id)),
        "device A's protected_app event should be in device B's inbox"
    );
    // Fail-secure: pulled events never change local protection configuration.
    let local_apps_b = protection_service::list_apps(&core_b, None).unwrap();
    assert!(local_apps_b.iter().all(|a| a.id != app.id), "pulled events must not be auto-applied");

    // ---- Isolation: a different cloud account sees none of these events ----
    let (core_c, _mailbox_c, _uid_c) = verified_account();
    let creds_c = unique_creds(&url, "c");
    cloud::register(&core_c, &creds_c).expect("register separate cloud account");
    let run_c = cloud::sync_now(&core_c, true);
    assert_eq!(run_c.status.state, "synced", "last error: {:?}", run_c.status.last_error);
    assert!(run_c.pushed >= 1, "own backfill is pushed");
    let inbox_c = cloud::list_inbox(&core_c, 500).unwrap();
    assert!(
        inbox_c.iter().all(|i| !app_event_ids.contains(&i.event_id)),
        "another cloud account must not receive device A's events"
    );
    assert!(inbox_c.iter().all(|i| i.entity_type != "protected_app"));

    // ---- Conflict: an older change for an existing entity is flagged ------
    let (entity_type, entity_id, newest_ts): (String, String, String) = {
        let conn = core_a.db.lock();
        conn.query_row(
            "SELECT entity_type, entity_id, client_updated_at FROM sync_events
             WHERE status = 'synced' AND entity_type = 'protected_app' AND entity_id = ?1
             ORDER BY client_updated_at DESC LIMIT 1",
            [app.id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("find synced protected_app event")
    };
    assert_eq!(entity_type, "protected_app");
    let newest = nexlock_core::util::parse_iso(&newest_ts).unwrap();
    let older_ts = nexlock_core::util::to_iso(newest - chrono::Duration::minutes(30));
    let stale_event_id = {
        let conn = core_a.db.lock();
        let id = uuid::Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sync_events (event_id, entity_type, entity_id, operation, payload, client_updated_at, status, attempts, created_at)
             VALUES (?1, 'protected_app', ?2, 'update', '{\"name\":\"Stale copy\"}', ?3, 'pending', 0, ?4)",
            rusqlite::params![id, entity_id, older_ts, nexlock_core::util::now_iso()],
        )
        .unwrap();
        id
    };
    let run_conflict = cloud::sync_now(&core_a, true);
    assert!(run_conflict.conflicts >= 1, "older event must be flagged as conflict, got {:?}", run_conflict.conflicts);
    let stale_row = repo::list_all(&core_a.db.lock(), 500)
        .unwrap()
        .into_iter()
        .find(|r| r.event_id == stale_event_id)
        .expect("stale row kept");
    assert_eq!(stale_row.status, "conflict", "conflicting event is retained, never discarded");
    assert!(stale_row.last_error.is_some());

    // ---- Sign out keeps the queue and disables further queueing ------------
    let counts_before = repo::counts(&core_a.db.lock()).unwrap();
    let kept_before = counts_before.0 + counts_before.3; // pending + conflicts
    assert!(kept_before >= 1, "at least the conflict row remains queued");
    let out = cloud::sign_out(&core_a).unwrap();
    assert!(!out.enabled && !out.signed_in);
    let counts_after = repo::counts(&core_a.db.lock()).unwrap();
    assert_eq!(counts_after.0 + counts_after.3, kept_before, "sign-out must keep queued events");

    eprintln!("live cloud test passed: url={url}");
}
