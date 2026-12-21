//! NEXLOCK background protection agent.
//!
//! Polls running processes with Toolhelp32, matches them against the enabled
//! protected applications (by canonical executable path), terminates a match,
//! and asks the desktop app to show a lock prompt. Credentials are verified by
//! the agent itself through `nexlock-core`; the UI only relays what the user
//! typed.
//!
//! Limitations (documented, not hidden): the agent runs in user mode. It can
//! only terminate processes owned by the same user and at the same integrity
//! level. Processes launched by another user, or elevated processes when the
//! agent is not elevated, cannot be stopped; those attempts are logged as
//! `suspicious_activity` events instead of being silently ignored.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::ipc::{pipe, AgentRequest, AgentResponse};
use nexlock_core::security::rate_limiter;
use nexlock_core::services::{authentication_service, mfa_service, protection_service};
use nexlock_core::util;
use nexlock_core::windows::{file_info, process_monitor, startup, windows_hello};
use nexlock_core::Core;

use windows::core::w;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
    TranslateMessage, HWND_MESSAGE, MSG, WINDOW_EX_STYLE, WINDOW_STYLE, WM_HOTKEY,
    WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
};

const POLL_INTERVAL_MS: u64 = 100;
const RELOAD_INTERVAL_SECS: u64 = 2;
const PROMPT_TIMEOUT_SECS: u64 = 180;
const FAILURE_LOG_THROTTLE_SECS: u64 = 60;
const INTEGRITY_CHECK_INTERVAL_SECS: u64 = 300;
const SLEEP_GAP_SECS: i64 = 15;
const HOTKEY_LOCK_ALL_ID: i32 = 1;

static SYSTEM_LISTENER_AGENT: OnceLock<Arc<Agent>> = OnceLock::new();

#[derive(Debug, Clone)]
struct AppGuard {
    app_id: i64,
    app_name: String,
    exe_path: String,
    exe_name: String,
    normalized_path: String,
    exe_sha256: Option<String>,
    path_verified: bool,
    rule: AppRule,
}

#[derive(Debug, Clone)]
struct PendingPrompt {
    request_id: String,
    app_id: i64,
    app_name: String,
    app_path: String,
    created_at: Instant,
    last_ui_spawn: Instant,
}

struct UnlockedApp {
    unlocked_at: Instant,
    seen_running: bool,
}

struct MemState {
    apps: Vec<AppGuard>,
    pending: Option<PendingPrompt>,
    unlocked: HashMap<i64, UnlockedApp>,
    failure_log: HashMap<u32, Instant>,
    integrity_checked_at: HashMap<i64, Instant>,
    tray_pid: Option<u32>,
    tray_missing_since: Option<Instant>,
    intentional_ui_exit: bool,
}

struct Agent {
    core: Arc<Core>,
    mem: Mutex<MemState>,
    elevated: bool,
    reload_requested: AtomicBool,
    shutdown_requested: AtomicBool,
    explicit_data_dir: Option<PathBuf>,
}

fn resolve_data_dir() -> (PathBuf, Option<PathBuf>) {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--data-dir" {
            if let Some(dir) = args.next() {
                if !dir.is_empty() {
                    let p = PathBuf::from(dir);
                    return (p.clone(), Some(p));
                }
            }
        }
    }
    let explicit_env = std::env::var_os("NEXLOCK_DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    (util::data_dir(), explicit_env)
}

fn main() {
    // Single instance: a second agent exits immediately.
    let _mutex = match acquire_single_instance_mutex() {
        Some(h) => h,
        None => return,
    };

    let (data_dir, explicit_data_dir) = resolve_data_dir();
    let core = match Core::open(&data_dir) {
        Ok(c) => Arc::new(c),
        Err(_) => return,
    };
    let agent = Arc::new(Agent {
        core,
        mem: Mutex::new(MemState {
            apps: Vec::new(),
            pending: None,
            unlocked: HashMap::new(),
            failure_log: HashMap::new(),
            integrity_checked_at: HashMap::new(),
            tray_pid: None,
            tray_missing_since: None,
            intentional_ui_exit: false,
        }),
        elevated: process_monitor::is_elevated(),
        reload_requested: AtomicBool::new(false),
        shutdown_requested: AtomicBool::new(false),
        explicit_data_dir,
    });

    reload_apps(&agent);

    // Pipe server for the desktop app.
    let pipe_agent = agent.clone();
    let _ = pipe::serve(move |req| handle_request(&pipe_agent, req));

    // Global Ctrl+Alt+L Lock-All hotkey + Win+L (WTS_SESSION_LOCK) listener.
    spawn_system_listener(agent.clone());

    // Monitor loop on the main thread.
    monitor_loop(agent);
}

unsafe extern "system" fn system_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_HOTKEY if wparam.0 as i32 == HOTKEY_LOCK_ALL_ID => {
            if let Some(agent) = SYSTEM_LISTENER_AGENT.get() {
                lock_all_with_reason(agent, "Global hotkey Ctrl+Alt+L");
            }
            LRESULT(0)
        }
        WM_WTSSESSION_CHANGE if wparam.0 as u32 == WTS_SESSION_LOCK => {
            if let Some(agent) = SYSTEM_LISTENER_AGENT.get() {
                let has_state = {
                    let mem = agent.mem.lock().unwrap();
                    !mem.unlocked.is_empty() || mem.pending.is_some()
                };
                if has_state {
                    lock_all_with_reason(agent, "Windows session locked");
                }
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn spawn_system_listener(agent: Arc<Agent>) {
    let _ = SYSTEM_LISTENER_AGENT.set(agent);
    let _ = std::thread::Builder::new()
        .name("nexlock-agent-events".into())
        .spawn(|| unsafe {
            let class_name = w!("NEXLOCK_Agent_Events");
            let hinstance = GetModuleHandleW(None).unwrap_or_default();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(system_wndproc),
                hInstance: hinstance.into(),
                lpszClassName: class_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                class_name,
                w!("NEXLOCK Agent"),
                WINDOW_STYLE::default(),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(hinstance.into()),
                None,
            );
            if let Ok(hwnd) = hwnd {
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                let _ = RegisterHotKey(
                    Some(hwnd),
                    HOTKEY_LOCK_ALL_ID,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    b'L' as u32,
                );
            } else {
                // Fall back to thread-associated hotkey if the message window failed.
                let _ = RegisterHotKey(
                    None,
                    HOTKEY_LOCK_ALL_ID,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    b'L' as u32,
                );
            }
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
}

fn acquire_single_instance_mutex() -> Option<HANDLE> {
    unsafe {
        let handle = CreateMutexW(None, false, w!("Local\\NEXLOCK_Agent")).ok()?;
        // CreateMutexW succeeds with a handle to the existing mutex when another
        // agent is already running; detect that via the last error code.
        let last = windows::Win32::Foundation::GetLastError();
        if last == windows::Win32::Foundation::ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(handle)
    }
}

const TAMPER_GUARD_APP_ID: i64 = -1;

fn db_app_id(app_id: i64) -> Option<i64> {
    (app_id > 0).then_some(app_id)
}

fn taskmgr_exe_path() -> Option<String> {
    let windir = std::env::var_os("WINDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let p = windir.join("System32").join("Taskmgr.exe");
    if p.is_file() {
        Some(p.to_string_lossy().to_string())
    } else {
        None
    }
}

fn reload_apps(agent: &Agent) {
    let apps = protection_service::list_apps(&agent.core, None).unwrap_or_default();
    let mut guards: Vec<AppGuard> = apps
        .into_iter()
        .filter(|a| a.enabled)
        .map(|a| {
            let rule = a
                .rule
                .clone()
                .unwrap_or_else(|| AppRule::default_for(a.id, 0));
            let normalized_path = process_monitor::normalize_path(&process_monitor::canonical_path(&a.exe_path));
            AppGuard {
                app_id: a.id,
                app_name: a.name,
                exe_path: a.exe_path,
                exe_name: a.exe_name.to_lowercase(),
                normalized_path,
                exe_sha256: a.exe_sha256,
                path_verified: a.path_verified,
                rule,
            }
        })
        .collect();

    if !guards.is_empty() && !guards.iter().any(|g| g.exe_name == "taskmgr.exe") {
        let tamper_guard = { repo::get_app_settings(&agent.core.db.lock()).tamper_guard_enabled };
        if tamper_guard {
            if let Some(tm_path) = taskmgr_exe_path() {
                let normalized_path =
                    process_monitor::normalize_path(&process_monitor::canonical_path(&tm_path));
                guards.push(AppGuard {
                    app_id: TAMPER_GUARD_APP_ID,
                    app_name: "Task Manager".into(),
                    exe_path: tm_path,
                    exe_name: "taskmgr.exe".into(),
                    normalized_path,
                    exe_sha256: None,
                    path_verified: true,
                    rule: AppRule::default_for(TAMPER_GUARD_APP_ID, 0),
                });
            }
        }
    }

    // Check SHA-256 integrity for newly added apps or once every 5 minutes.
    let due_checks: Vec<(i64, String, String, String, bool)> = {
        let mut mem = agent.mem.lock().unwrap();
        let active_ids: HashSet<i64> = guards.iter().map(|g| g.app_id).collect();
        mem.integrity_checked_at.retain(|id, _| active_ids.contains(id));
        let mut due = Vec::new();
        for g in &guards {
            let Some(expected) = g.exe_sha256.clone() else { continue };
            let should_check = match mem.integrity_checked_at.get(&g.app_id) {
                Some(t) => t.elapsed() >= Duration::from_secs(INTEGRITY_CHECK_INTERVAL_SECS),
                None => true,
            };
            if should_check {
                mem.integrity_checked_at.insert(g.app_id, Instant::now());
                due.push((g.app_id, g.app_name.clone(), g.exe_path.clone(), expected, g.path_verified));
            }
        }
        mem.apps = guards;
        mem.unlocked.retain(|id, _| active_ids.contains(id));
        if let Some(p) = &mem.pending {
            if !active_ids.contains(&p.app_id) {
                mem.pending = None;
            }
        }
        due
    };

    for (app_id, app_name, exe_path, expected_sha, was_verified) in due_checks {
        let actual_sha = file_info::sha256_file(&exe_path);
        let ok = actual_sha
            .as_deref()
            .map(|h| h.eq_ignore_ascii_case(&expected_sha))
            .unwrap_or(false);
        if ok != was_verified {
            let conn = agent.core.db.lock();
            let _ = repo::set_app_lock_flags(&conn, app_id, true, Some(ok));
            drop(conn);
            if !ok {
                let reason = if actual_sha.is_none() {
                    "executable could not be read"
                } else {
                    "executable SHA-256 changed since it was protected (app updated or replaced)"
                };
                let desc = format!("Path verification failed for {app_name}: {reason}.");
                log_event(&agent.core, "path_verification_failed", "warning", &desc, Some(app_id), None);
            }
        }
    }
}

fn check_tray_watchdog(agent: &Arc<Agent>) {
    let should_respawn = {
        let mut mem = agent.mem.lock().unwrap();
        if mem.intentional_ui_exit {
            false
        } else if let Some(pid) = mem.tray_pid {
            if process_monitor::process_alive(pid) {
                mem.tray_missing_since = None;
                false
            } else {
                let first = *mem.tray_missing_since.get_or_insert_with(Instant::now);
                // Short grace window so clean back-to-back updates/uninstalls do
                // not race with a respawn.
                if first.elapsed() >= Duration::from_millis(250) {
                    mem.tray_pid = None;
                    mem.tray_missing_since = None;
                    true
                } else {
                    false
                }
            }
        } else {
            false
        }
    };
    if should_respawn {
        if let Some(ui) = ui_exe_path() {
            if ui.is_file() {
                let _ = process_monitor::spawn_detached_breakaway(
                    &ui,
                    &["--minimized"],
                    agent.explicit_data_dir.as_deref(),
                );
                log_event(
                    &agent.core,
                    "agent_restarted",
                    "warning",
                    "Desktop tray shell stopped unexpectedly and was restarted by the protection agent.",
                    None,
                    None,
                );
            }
        }
    }
}

fn monitor_loop(agent: Arc<Agent>) {
    let mut last_reload = Instant::now();
    let mut last_watchdog = Instant::now();
    let mut last_mono = Instant::now();
    let mut last_wall = SystemTime::now();
    loop {
        if agent.shutdown_requested.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
        if agent.shutdown_requested.load(Ordering::SeqCst) {
            break;
        }

        let now = Instant::now();
        if now.duration_since(last_watchdog) >= Duration::from_millis(200) {
            check_tray_watchdog(&agent);
            last_watchdog = now;
        }
        let wall_now = SystemTime::now();
        // Detect system sleep/hibernate resume via wall-clock vs monotonic drift.
        let mono_secs = now.duration_since(last_mono).as_secs() as i64;
        let wall_secs = wall_now
            .duration_since(last_wall)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(mono_secs);
        last_mono = now;
        last_wall = wall_now;
        if wall_secs - mono_secs >= SLEEP_GAP_SECS {
            let has_unlocked = !agent.mem.lock().unwrap().unlocked.is_empty();
            if has_unlocked {
                lock_all_with_reason(&agent, "Windows resumed from sleep");
            }
        }

        if agent.reload_requested.swap(false, Ordering::SeqCst)
            || now.duration_since(last_reload) >= Duration::from_secs(RELOAD_INTERVAL_SECS)
        {
            reload_apps(&agent);
            last_reload = now;
        }

        // Expire stale prompts (e.g. the user closed the prompt window).
        {
            let mut mem = agent.mem.lock().unwrap();
            if let Some(p) = &mem.pending {
                if p.created_at.elapsed() >= Duration::from_secs(PROMPT_TIMEOUT_SECS) {
                    mem.pending = None;
                }
            }
        }

        // Protection paused by the user: do not lock anything.
        if protection_service::is_protection_paused(&agent.core) {
            continue;
        }

        let apps = { agent.mem.lock().unwrap().apps.clone() };
        if apps.is_empty() {
            continue;
        }

        let snapshot = process_monitor::snapshot_processes();

        // Collect all running PIDs matching each protected app's canonical path
        // once per tick. Every match is verified by canonical full path.
        let mut matching_pids: HashMap<i64, Vec<u32>> = HashMap::new();
        for proc_info in &snapshot {
            let candidates: Vec<&AppGuard> = apps
                .iter()
                .filter(|a| a.exe_name == proc_info.name)
                .collect();
            if candidates.is_empty() {
                continue;
            }
            let Some(full_path) = process_monitor::process_image_path(proc_info.pid) else {
                continue;
            };
            let running_norm = process_monitor::normalize_path(&process_monitor::canonical_path(&full_path));
            for guard in candidates {
                if running_norm == guard.normalized_path {
                    matching_pids.entry(guard.app_id).or_default().push(proc_info.pid);
                }
            }
        }

        apply_relocks(&agent, &apps, &matching_pids);

        // Enforce locks on ALL matching PIDs of every non-unlocked app — even
        // while a lock prompt is already open or the user is locked out. Never
        // skip termination because `pending` is set (that allowed multi-process
        // apps or repeated launches to slip past the lock).
        let mut first_blocked: Option<(AppGuard, u32)> = None;
        let mut prompt_app_seen = false;
        for guard in &apps {
            // Respect per-app `require_auth_on_launch` and `schedule` rules.
            if !guard.rule.require_auth_on_launch {
                continue;
            }
            if !protection_service::schedule_active(guard.rule.schedule.as_deref()) {
                continue;
            }
            let Some(pids) = matching_pids.get(&guard.app_id) else {
                continue;
            };
            let is_unlocked = {
                let mem = agent.mem.lock().unwrap();
                mem.unlocked.contains_key(&guard.app_id)
            };
            if is_unlocked {
                continue;
            }

            for &pid in pids {
                let terminated = process_monitor::terminate_pid(pid);
                if terminated {
                    if first_blocked.is_none() {
                        first_blocked = Some((guard.clone(), pid));
                    }
                    let pending_matches = {
                        let mem = agent.mem.lock().unwrap();
                        mem.pending.as_ref().map(|p| p.app_id == guard.app_id).unwrap_or(false)
                    };
                    if pending_matches {
                        prompt_app_seen = true;
                    }
                } else {
                    // Cannot stop the process (typically an elevated process while
                    // the agent runs unelevated). Report it honestly, throttled.
                    let mut mem = agent.mem.lock().unwrap();
                    let should_log = match mem.failure_log.get(&pid) {
                        Some(t) => t.elapsed() >= Duration::from_secs(FAILURE_LOG_THROTTLE_SECS),
                        None => true,
                    };
                    if should_log {
                        mem.failure_log.insert(pid, Instant::now());
                        drop(mem);
                        let metadata = format!("{{\"appId\":{},\"pid\":{}}}", guard.app_id, pid);
                        let desc = format!(
                            "NEXLOCK could not stop {} (PID {}) because it runs with higher privileges than the agent. Run the agent as administrator for full coverage.",
                            guard.app_name, pid
                        );
                        log_event(&agent.core, "suspicious_activity", "critical", &desc, db_app_id(guard.app_id), Some(&metadata));
                    }
                }
            }
        }

        // Deduplicate prompt creation (one prompt at a time), and if the user
        // tries to open the already-pending app again, bring the prompt back up
        // (throttled to every 2 seconds) without ever leaving the app running.
        if let Some((guard, pid)) = first_blocked {
            let action = {
                let mut mem = agent.mem.lock().unwrap();
                match mem.pending.as_mut() {
                    None => Some((true, 0i64, String::new())),
                    Some(p) if prompt_app_seen && p.last_ui_spawn.elapsed() >= Duration::from_secs(2) => {
                        p.last_ui_spawn = Instant::now();
                        Some((false, p.app_id, p.request_id.clone()))
                    }
                    Some(_) => None,
                }
            };
            match action {
                Some((true, _, _)) => create_prompt(&agent, &guard, pid),
                Some((false, app_id, req_id)) => {
                    spawn_lock_prompt_ui(agent.explicit_data_dir.as_deref(), app_id, &req_id)
                }
                None => {}
            }
        }
    }
}

fn apply_relocks(agent: &Arc<Agent>, apps: &[AppGuard], matching_pids: &HashMap<i64, Vec<u32>>) {
    let idle_secs = process_monitor::system_idle_seconds();
    let mut relocked: Vec<(i64, String)> = Vec::new();
    {
        let mut mem = agent.mem.lock().unwrap();
        let ids: Vec<i64> = mem.unlocked.keys().copied().collect();
        for app_id in ids {
            let Some(guard) = apps.iter().find(|a| a.app_id == app_id) else {
                mem.unlocked.remove(&app_id);
                continue;
            };
            let pids = matching_pids.get(&app_id);
            let is_running = pids.map(|v| !v.is_empty()).unwrap_or(false);
            let Some(state) = mem.unlocked.get_mut(&app_id) else { continue };
            if is_running {
                state.seen_running = true;
            } else if state.seen_running || state.unlocked_at.elapsed() >= Duration::from_secs(10) {
                // Re-lock once all processes of the unlocked app have exited
                // (with a 10 s startup grace window after relaunch).
                mem.unlocked.remove(&app_id);
                continue;
            }
            let timeout_hit = guard
                .rule
                .lock_after_timeout_minutes
                .map(|m| m > 0 && state.unlocked_at.elapsed() >= Duration::from_secs(m as u64 * 60))
                .unwrap_or(false);
            let idle_hit = guard
                .rule
                .lock_after_inactivity_minutes
                .map(|m| m > 0 && idle_secs >= m as u64 * 60)
                .unwrap_or(false);
            if timeout_hit || idle_hit {
                if let Some(list) = pids {
                    for &pid in list {
                        let _ = process_monitor::terminate_pid(pid);
                    }
                }
                mem.unlocked.remove(&app_id);
                relocked.push((app_id, guard.app_name.clone()));
            }
        }
    }
    for (app_id, name) in relocked {
        let desc = format!("{} was locked again after the configured timeout or inactivity.", name);
        log_event(&agent.core, "app_launch_blocked", "info", &desc, db_app_id(app_id), None);
    }
}

fn create_prompt(agent: &Arc<Agent>, guard: &AppGuard, pid: u32) {
    let request_id = uuid::Uuid::new_v4().to_string();
    {
        let mut mem = agent.mem.lock().unwrap();
        let now = Instant::now();
        mem.pending = Some(PendingPrompt {
            request_id: request_id.clone(),
            app_id: guard.app_id,
            app_name: guard.app_name.clone(),
            app_path: guard.exe_path.clone(),
            created_at: now,
            last_ui_spawn: now,
        });
    }
    let metadata = format!("{{\"appId\":{},\"pid\":{}}}", guard.app_id, pid);
    let desc = format!("Launch of {} was blocked pending authentication.", guard.app_name);
    log_event(&agent.core, "app_launch_blocked", "warning", &desc, db_app_id(guard.app_id), Some(&metadata));
    spawn_lock_prompt_ui(agent.explicit_data_dir.as_deref(), guard.app_id, &request_id);
}

fn ui_exe_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("NEXLOCK_UI_EXE") {
        if !p.trim().is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("NEXLOCK.exe"))
}

fn spawn_lock_prompt_ui(data_dir_override: Option<&std::path::Path>, app_id: i64, request_id: &str) {
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(ui) = ui_exe_path() else { return };
    if !ui.is_file() {
        return;
    }
    let mut cmd = Command::new(ui);
    cmd.arg("--lock-prompt")
        .arg(app_id.to_string())
        .arg("--request-id")
        .arg(request_id)
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    if let Some(dir) = data_dir_override {
        cmd.env("NEXLOCK_DATA_DIR", dir);
    }
    let _ = cmd.spawn();
}

fn log_event(
    core: &Core,
    event_type: &str,
    severity: &str,
    description: &str,
    app_id: Option<i64>,
    metadata: Option<&str>,
) {
    let conn = core.db.lock();
    let user_id = repo::get_user(&conn).ok().flatten().map(|u| u.id);
    let _ = repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id,
            event_type,
            severity,
            description,
            app_id,
            metadata,
        },
    );
}

// ---------------------------------------------------------------------------
// Pipe request handling
// ---------------------------------------------------------------------------

fn handle_request(agent: &Arc<Agent>, req: AgentRequest) -> AgentResponse {
    match req {
        AgentRequest::Ping => AgentResponse::Pong,
        AgentRequest::Status => AgentResponse::Status {
            status: build_status(agent),
        },
        AgentRequest::GetPending => AgentResponse::Pending {
            prompt: build_prompt(agent),
        },
        AgentRequest::SubmitUnlock {
            request_id,
            method,
            credential,
            totp,
        } => AgentResponse::Unlock {
            result: submit_unlock(agent, &request_id, &method, &credential, totp.as_deref()),
        },
        AgentRequest::DismissPrompt { request_id } => {
            let dismissed = {
                let mut mem = agent.mem.lock().unwrap();
                match &mem.pending {
                    Some(p) if p.request_id == request_id => {
                        let info = (p.app_id, p.app_name.clone());
                        mem.pending = None;
                        Some(info)
                    }
                    _ => None,
                }
            };
            if let Some((app_id, name)) = dismissed {
                let desc = format!("{} was not unlocked: the lock prompt was closed.", name);
                log_event(&agent.core, "app_access_denied", "info", &desc, db_app_id(app_id), None);
            }
            AgentResponse::Ok
        }
        AgentRequest::LockAll => {
            lock_all(agent);
            AgentResponse::Ok
        }
        AgentRequest::Reload => {
            reload_apps(agent);
            AgentResponse::Ok
        }
        AgentRequest::Shutdown => {
            agent.shutdown_requested.store(true, Ordering::SeqCst);
            AgentResponse::Ok
        }
        AgentRequest::RegisterTray { pid } => {
            let mut mem = agent.mem.lock().unwrap();
            mem.tray_pid = Some(pid);
            mem.tray_missing_since = None;
            mem.intentional_ui_exit = false;
            AgentResponse::Ok
        }
        AgentRequest::IntentionalUiExit => {
            let mut mem = agent.mem.lock().unwrap();
            mem.intentional_ui_exit = true;
            mem.tray_pid = None;
            mem.tray_missing_since = None;
            AgentResponse::Ok
        }
    }
}

fn build_status(agent: &Arc<Agent>) -> AgentStatus {
    let paused = protection_service::is_protection_paused(&agent.core);
    let profile = protection_service::active_profile(&agent.core)
        .map(|p| p.name)
        .unwrap_or_else(|_| "Default".into());
    let (protected_count, pending_app_id, pending_app_name, pending_request_id) = {
        let mem = agent.mem.lock().unwrap();
        (
            mem.apps.iter().filter(|a| a.app_id > 0).count() as u32,
            mem.pending.as_ref().map(|p| p.app_id),
            mem.pending.as_ref().map(|p| p.app_name.clone()),
            mem.pending.as_ref().map(|p| p.request_id.clone()),
        )
    };
    let (guard_service_installed, guard_service_running) = startup::guard_service_status();
    AgentStatus {
        pid: std::process::id(),
        running: true,
        elevated: agent.elevated,
        paused,
        profile,
        protected_count,
        pending_app_id,
        pending_app_name,
        pending_request_id,
        autostart_enabled: startup::is_agent_autostart(),
        elevated_task_installed: startup::elevated_task_installed(),
        guard_service_installed,
        guard_service_running,
    }
}

fn build_prompt(agent: &Arc<Agent>) -> Option<LockPromptInfo> {
    let pending = { agent.mem.lock().unwrap().pending.clone() }?;
    let settings = { repo::get_app_settings(&agent.core.db.lock()) };
    let (pin_enabled, hello_enabled) = {
        let conn = agent.core.db.lock();
        let user = repo::get_user(&conn).ok().flatten();
        match user {
            Some(u) => {
                let pin = repo::get_auth_method(&conn, u.id, "pin")
                    .ok()
                    .flatten()
                    .map(|m| m.enabled)
                    .unwrap_or(false);
                let hello = repo::get_auth_method(&conn, u.id, "windows_hello")
                    .ok()
                    .flatten()
                    .map(|m| m.enabled)
                    .unwrap_or(false);
                (pin, hello)
            }
            None => (false, false),
        }
    };
    let mfa_enabled = authentication_service::account_mfa_enabled(&agent.core).unwrap_or(false);
    let hello_available = windows_hello::is_available();
    let mut methods = vec!["password".to_string()];
    if pin_enabled {
        methods.push("pin".into());
    }
    if hello_enabled && hello_available {
        methods.push("hello".into());
    }
    let lockout = authentication_service::primary_lockout(&agent.core);
    Some(LockPromptInfo {
        app_id: pending.app_id,
        app_name: pending.app_name,
        app_path: pending.app_path,
        request_id: pending.request_id,
        methods,
        pin_enabled,
        hello_enabled,
        hello_available,
        mfa_required: mfa_enabled && settings.require_mfa_for_unlock,
        locked_out_seconds: if lockout.locked { lockout.seconds_remaining } else { 0 },
        locked_out_message: if lockout.locked {
            Some(rate_limiter::format_lockout(lockout.seconds_remaining))
        } else {
            None
        },
    })
}

fn submit_unlock(agent: &Arc<Agent>, request_id: &str, method: &str, credential: &str, totp: Option<&str>) -> UnlockResult {
    let pending = {
        let mem = agent.mem.lock().unwrap();
        match &mem.pending {
            Some(p) if p.request_id == request_id => Some(p.clone()),
            _ => None,
        }
    };
    let Some(pending) = pending else {
        return UnlockResult {
            ok: false,
            message: "This unlock request is no longer active.".into(),
            remaining_attempts: None,
            locked_out_seconds: None,
        };
    };

    let lockout = authentication_service::primary_lockout(&agent.core);
    if lockout.locked {
        return UnlockResult {
            ok: false,
            message: rate_limiter::format_lockout(lockout.seconds_remaining),
            remaining_attempts: Some(0),
            locked_out_seconds: Some(lockout.seconds_remaining),
        };
    }

    let user = match authentication_service::authenticate_primary(&agent.core, method, credential, "lock_prompt") {
        Ok(u) => u,
        Err(e) => {
            let st = authentication_service::primary_lockout(&agent.core);
            return UnlockResult {
                ok: false,
                message: e.to_string(),
                remaining_attempts: Some(st.attempts_remaining),
                locked_out_seconds: if st.locked { Some(st.seconds_remaining) } else { None },
            };
        }
    };

    let settings = { repo::get_app_settings(&agent.core.db.lock()) };
    let mfa_enabled = mfa_service::is_enabled(&agent.core, user.id).unwrap_or(false);
    if mfa_enabled && settings.require_mfa_for_unlock {
        let code = totp.unwrap_or("").trim();
        if code.is_empty() {
            return UnlockResult {
                ok: false,
                message: "Enter the 6-digit code from Google Authenticator.".into(),
                remaining_attempts: None,
                locked_out_seconds: None,
            };
        }
        if let Err(e) = mfa_service::verify_totp(&agent.core, user.id, code, "lock_prompt") {
            let st = authentication_service::primary_lockout(&agent.core);
            return UnlockResult {
                ok: false,
                message: e.to_string(),
                remaining_attempts: Some(st.attempts_remaining),
                locked_out_seconds: if st.locked { Some(st.seconds_remaining) } else { None },
            };
        }
    }

    // Mark unlocked BEFORE spawning so the monitor loop cannot race and kill
    // the freshly relaunched process; roll back if launching fails.
    {
        let mut mem = agent.mem.lock().unwrap();
        mem.unlocked.insert(
            pending.app_id,
            UnlockedApp {
                unlocked_at: Instant::now(),
                seen_running: false,
            },
        );
    }

    let launch_error: Option<String> = match process_monitor::spawn_executable(&pending.app_path) {
        Ok(_pid) => None,
        Err(e) => {
            agent.mem.lock().unwrap().unlocked.remove(&pending.app_id);
            Some(e.to_string())
        }
    };

    if launch_error.is_none() {
        let mut mem = agent.mem.lock().unwrap();
        if mem.pending.as_ref().map(|p| p.request_id.as_str()) == Some(request_id) {
            mem.pending = None;
        }
    }

    match launch_error {
        Some(err) => UnlockResult {
            ok: false,
            message: format!("Unlocked, but {} could not be restarted: {err}", pending.app_name),
            remaining_attempts: None,
            locked_out_seconds: None,
        },
        None => {
            let metadata = format!("{{\"appId\":{},\"method\":\"{}\"}}", pending.app_id, method);
            let desc = format!("{} was unlocked.", pending.app_name);
            log_event(&agent.core, "app_unlocked", "info", &desc, db_app_id(pending.app_id), Some(&metadata));
            UnlockResult {
                ok: true,
                message: format!("Unlocked. Launching {}...", pending.app_name),
                remaining_attempts: None,
                locked_out_seconds: None,
            }
        }
    }
}

fn lock_all(agent: &Arc<Agent>) {
    lock_all_with_reason(agent, "Lock all");
}

fn lock_all_with_reason(agent: &Arc<Agent>, reason: &str) {
    let apps = { agent.mem.lock().unwrap().apps.clone() };
    if apps.is_empty() {
        return;
    }
    let snapshot = process_monitor::snapshot_processes();
    let mut terminated = 0usize;
    for proc_info in &snapshot {
        let Some(guard) = apps.iter().find(|a| a.exe_name == proc_info.name) else {
            continue;
        };
        let Some(full_path) = process_monitor::process_image_path(proc_info.pid) else {
            continue;
        };
        let running_norm = process_monitor::normalize_path(&process_monitor::canonical_path(&full_path));
        if running_norm != guard.normalized_path {
            continue;
        }
        if process_monitor::terminate_pid(proc_info.pid) {
            terminated += 1;
        }
    }
    {
        let mut mem = agent.mem.lock().unwrap();
        mem.unlocked.clear();
        mem.pending = None;
    }
    let desc = format!("{reason}: {terminated} protected process(es) were closed and unlocks were cleared.");
    log_event(&agent.core, "lock_all", "info", &desc, None, None);
}
