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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::ipc::{pipe, AgentRequest, AgentResponse};
use nexlock_core::security::rate_limiter;
use nexlock_core::services::{authentication_service, mfa_service, protection_service};
use nexlock_core::util;
use nexlock_core::windows::{process_monitor, startup, windows_hello};
use nexlock_core::Core;

use windows::core::w;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::CreateMutexW;

const POLL_INTERVAL_MS: u64 = 100;
const RELOAD_INTERVAL_SECS: u64 = 2;
const PROMPT_TIMEOUT_SECS: u64 = 180;
const FAILURE_LOG_THROTTLE_SECS: u64 = 60;

#[derive(Debug, Clone)]
struct AppGuard {
    app_id: i64,
    app_name: String,
    exe_path: String,
    exe_name: String,
    normalized_path: String,
    rule: AppRule,
}

#[derive(Debug, Clone)]
struct PendingPrompt {
    request_id: String,
    app_id: i64,
    app_name: String,
    app_path: String,
    created_at: Instant,
}

struct UnlockedApp {
    allowed_pids: HashSet<u32>,
    unlocked_at: Instant,
}

struct MemState {
    apps: Vec<AppGuard>,
    pending: Option<PendingPrompt>,
    unlocked: HashMap<i64, UnlockedApp>,
    failure_log: HashMap<u32, Instant>,
}

struct Agent {
    core: Arc<Core>,
    mem: Mutex<MemState>,
    elevated: bool,
    reload_requested: AtomicBool,
}

fn main() {
    // Single instance: a second agent exits immediately.
    let _mutex = match acquire_single_instance_mutex() {
        Some(h) => h,
        None => return,
    };

    let data_dir = util::data_dir();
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
        }),
        elevated: process_monitor::is_elevated(),
        reload_requested: AtomicBool::new(false),
    });

    reload_apps(&agent);

    // Pipe server for the desktop app.
    let pipe_agent = agent.clone();
    let _ = pipe::serve(move |req| handle_request(&pipe_agent, req));

    // Monitor loop on the main thread.
    monitor_loop(agent);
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

fn reload_apps(agent: &Agent) {
    let apps = protection_service::list_apps(&agent.core, None).unwrap_or_default();
    let guards: Vec<AppGuard> = apps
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
                rule,
            }
        })
        .collect();
    let mut mem = agent.mem.lock().unwrap();
    mem.apps = guards;
    let ids: HashSet<i64> = mem.apps.iter().map(|a| a.app_id).collect();
    mem.unlocked.retain(|id, _| ids.contains(id));
    if let Some(p) = &mem.pending {
        if !ids.contains(&p.app_id) {
            mem.pending = None;
        }
    }
}

fn monitor_loop(agent: Arc<Agent>) {
    let mut last_reload = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));

        let now = Instant::now();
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
        let running_pids: HashSet<u32> = snapshot.iter().map(|p| p.pid).collect();

        apply_relocks(&agent, &apps, &running_pids);

        // Look for protected applications that are not explicitly unlocked.
        for proc_info in &snapshot {
            let Some(guard) = apps.iter().find(|a| a.exe_name == proc_info.name) else {
                continue;
            };
            let Some(full_path) = process_monitor::process_image_path(proc_info.pid) else {
                continue;
            };
            let running_norm = process_monitor::normalize_path(&process_monitor::canonical_path(&full_path));
            if running_norm != guard.normalized_path {
                // Same file name but a different executable: never touch it.
                continue;
            }

            let (allowed, pending_for_app) = {
                let mem = agent.mem.lock().unwrap();
                let allowed = mem
                    .unlocked
                    .get(&guard.app_id)
                    .map(|u| u.allowed_pids.contains(&proc_info.pid))
                    .unwrap_or(false);
                let pending_for_app = mem.pending.as_ref().map(|p| p.app_id == guard.app_id).unwrap_or(false);
                (allowed, pending_for_app)
            };
            if allowed || pending_for_app {
                continue;
            }

            let terminated = process_monitor::terminate_pid(proc_info.pid);
            if terminated {
                create_prompt(&agent, guard, proc_info.pid);
                break; // one prompt at a time
            } else {
                // Cannot stop the process (typically an elevated process while
                // the agent runs unelevated). Report it honestly, throttled.
                let mut mem = agent.mem.lock().unwrap();
                let should_log = match mem.failure_log.get(&proc_info.pid) {
                    Some(t) => t.elapsed() >= Duration::from_secs(FAILURE_LOG_THROTTLE_SECS),
                    None => true,
                };
                if should_log {
                    mem.failure_log.insert(proc_info.pid, Instant::now());
                    drop(mem);
                    let metadata = format!("{{\"appId\":{},\"pid\":{}}}", guard.app_id, proc_info.pid);
                    let desc = format!(
                        "NEXLOCK could not stop {} (PID {}) because it runs with higher privileges than the agent. Run the agent as administrator for full coverage.",
                        guard.app_name, proc_info.pid
                    );
                    log_event(&agent.core, "suspicious_activity", "critical", &desc, Some(guard.app_id), Some(&metadata));
                }
            }
        }
    }
}

fn apply_relocks(agent: &Arc<Agent>, apps: &[AppGuard], running_pids: &HashSet<u32>) {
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
            let Some(state) = mem.unlocked.get_mut(&app_id) else { continue };
            // Forget PIDs that already exited.
            state.allowed_pids.retain(|pid| running_pids.contains(pid));
            if state.allowed_pids.is_empty() {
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
                for pid in state.allowed_pids.iter() {
                    let _ = process_monitor::terminate_pid(*pid);
                }
                mem.unlocked.remove(&app_id);
                relocked.push((app_id, guard.app_name.clone()));
            }
        }
    }
    for (app_id, name) in relocked {
        let desc = format!("{} was locked again after the configured timeout or inactivity.", name);
        log_event(&agent.core, "app_launch_blocked", "info", &desc, Some(app_id), None);
    }
}

fn create_prompt(agent: &Arc<Agent>, guard: &AppGuard, pid: u32) {
    let request_id = uuid::Uuid::new_v4().to_string();
    {
        let mut mem = agent.mem.lock().unwrap();
        mem.pending = Some(PendingPrompt {
            request_id: request_id.clone(),
            app_id: guard.app_id,
            app_name: guard.app_name.clone(),
            app_path: guard.exe_path.clone(),
            created_at: Instant::now(),
        });
    }
    let metadata = format!("{{\"appId\":{},\"pid\":{}}}", guard.app_id, pid);
    let desc = format!("Launch of {} was blocked pending authentication.", guard.app_name);
    log_event(&agent.core, "app_launch_blocked", "warning", &desc, Some(guard.app_id), Some(&metadata));
    spawn_lock_prompt_ui(guard.app_id, &request_id);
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

fn spawn_lock_prompt_ui(app_id: i64, request_id: &str) {
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(ui) = ui_exe_path() else { return };
    if !ui.is_file() {
        return;
    }
    let _ = Command::new(ui)
        .arg("--lock-prompt")
        .arg(app_id.to_string())
        .arg("--request-id")
        .arg(request_id)
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .spawn();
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
                log_event(&agent.core, "app_access_denied", "info", &desc, Some(app_id), None);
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
            mem.apps.len() as u32,
            mem.pending.as_ref().map(|p| p.app_id),
            mem.pending.as_ref().map(|p| p.app_name.clone()),
            mem.pending.as_ref().map(|p| p.request_id.clone()),
        )
    };
    AgentStatus {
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

    // Success: relaunch the application and remember the new PID as allowed.
    let mut launched_pid: Option<u32> = None;
    let mut launch_error: Option<String> = None;
    match process_monitor::spawn_executable(&pending.app_path) {
        Ok(pid) => launched_pid = Some(pid),
        Err(e) => launch_error = Some(e.to_string()),
    }

    {
        let mut mem = agent.mem.lock().unwrap();
        if mem.pending.as_ref().map(|p| p.request_id.as_str()) == Some(request_id) {
            mem.pending = None;
        }
        let entry = mem.unlocked.entry(pending.app_id).or_insert_with(|| UnlockedApp {
            allowed_pids: HashSet::new(),
            unlocked_at: Instant::now(),
        });
        entry.allowed_pids.clear();
        if let Some(pid) = launched_pid {
            entry.allowed_pids.insert(pid);
        }
        entry.unlocked_at = Instant::now();
    }

    let metadata = format!("{{\"appId\":{},\"method\":\"{}\"}}", pending.app_id, method);
    let desc = format!("{} was unlocked.", pending.app_name);
    log_event(&agent.core, "app_unlocked", "info", &desc, Some(pending.app_id), Some(&metadata));

    match launch_error {
        Some(err) => UnlockResult {
            ok: false,
            message: format!("Unlocked, but {} could not be restarted: {err}", pending.app_name),
            remaining_attempts: None,
            locked_out_seconds: None,
        },
        None => UnlockResult {
            ok: true,
            message: format!("Unlocked. Launching {}...", pending.app_name),
            remaining_attempts: None,
            locked_out_seconds: None,
        },
    }
}

fn lock_all(agent: &Arc<Agent>) {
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
    let desc = format!("Lock all: {terminated} protected process(es) were closed and unlocks were cleared.");
    log_event(&agent.core, "lock_all", "info", &desc, None, None);
}
