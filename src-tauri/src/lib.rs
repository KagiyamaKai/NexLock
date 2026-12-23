//! NEXLOCK desktop shell: Tauri commands, tray, single-instance handling,
//! deep links and the background cloud-sync trigger. All security-sensitive
//! work happens in `nexlock-core`; this layer only validates the in-memory UI
//! session and forwards requests. The session token lives in memory only and
//! is never exposed to the frontend or stored in localStorage.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager, State};

use nexlock_core::database::models::*;
use nexlock_core::database::repositories as repo;
use nexlock_core::email::smtp;
use nexlock_core::errors::{AppError, AppResult};
use nexlock_core::ipc::{pipe, AgentRequest, AgentResponse};
use nexlock_core::services::{
    account_service, authentication_service, cloud_sync_service as cloud, email_service,
    email_verification_service as email_verify, monitoring_service, mfa_service,
    notification_service, protection_service, recovery_service,
};
use nexlock_core::windows::{startup, windows_hello};
use nexlock_core::Core;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const AGENT_TIMEOUT: Duration = Duration::from_secs(3);

static SYNC_RUNNING: AtomicBool = AtomicBool::new(false);
static UNINSTALL_AUTHORIZED: AtomicBool = AtomicBool::new(false);
static AGENT_SWITCHING: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static AGENT_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

struct ActiveSession {
    token: String,
    user_id: i64,
}

pub struct AppState {
    core: Arc<Core>,
    session: Mutex<Option<ActiveSession>>,
}

impl AppState {
    fn new(core: Arc<Core>) -> Self {
        AppState {
            core,
            session: Mutex::new(None),
        }
    }

    fn user_id(&self) -> AppResult<i64> {
        let guard = self.session.lock().unwrap();
        let session = guard
            .as_ref()
            .ok_or_else(|| AppError::Unauthorized("Unlock NEXLOCK to continue.".into()))?;
        let valid = authentication_service::validate_session(&self.core, &session.token)?;
        match valid {
            Some(_) => Ok(session.user_id),
            None => Err(AppError::Unauthorized(
                "Your session has ended. Unlock NEXLOCK again.".into(),
            )),
        }
    }

    fn current_session_id(&self) -> Option<i64> {
        let guard = self.session.lock().unwrap();
        let session = guard.as_ref()?;
        let valid = authentication_service::validate_session(&self.core, &session.token).ok()??;
        Some(valid.0.id)
    }

    fn set_session(&self, token: String, user_id: i64, _email: String) {
        *self.session.lock().unwrap() = Some(ActiveSession { token, user_id });
    }

    fn clear_session(&self) {
        if let Some(session) = self.session.lock().unwrap().take() {
            let _ = authentication_service::revoke_session_by_token(&self.core, &session.token);
        }
    }
}

type CmdResult<T> = Result<T, String>;

fn err(e: AppError) -> String {
    e.to_string()
}

fn uid(state: &State<'_, AppState>) -> CmdResult<i64> {
    state.user_id().map_err(err)
}

// ---------------------------------------------------------------------------
// Background helpers: agent, sync
// ---------------------------------------------------------------------------

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn agent_exe_path() -> PathBuf {
    if let Ok(p) = std::env::var("NEXLOCK_AGENT_EXE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    exe_dir().join("nexlock-agent.exe")
}

fn service_exe_path() -> PathBuf {
    if let Ok(p) = std::env::var("NEXLOCK_SERVICE_EXE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    exe_dir().join("nexlock-service.exe")
}

fn agent_status_quiet() -> Option<AgentStatus> {
    match pipe::request_timeout(&AgentRequest::Status, AGENT_TIMEOUT) {
        Ok(AgentResponse::Status { status }) => Some(status),
        _ => None,
    }
}

fn agent_running() -> bool {
    pipe::agent_available()
}

fn shutdown_agent_and_wait() {
    if !agent_running() {
        return;
    }
    let _ = pipe::request_timeout(&AgentRequest::Shutdown, AGENT_TIMEOUT);
    for _ in 0..25 {
        std::thread::sleep(Duration::from_millis(80));
        if !agent_running() {
            break;
        }
    }
}

fn spawn_agent_process() {
    let path = agent_exe_path();
    if !path.is_file() {
        return;
    }
    #[cfg(windows)]
    {
        let _ = nexlock_core::windows::process_monitor::spawn_detached_breakaway(&path, &[], None);
    }
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        if agent_running() {
            break;
        }
    }
}

fn register_tray_pid() {
    let _ = pipe::request_timeout(
        &AgentRequest::RegisterTray {
            pid: std::process::id(),
        },
        AGENT_TIMEOUT,
    );
    if let Ok(AgentResponse::Status { status }) =
        pipe::request_timeout(&AgentRequest::Status, AGENT_TIMEOUT)
    {
        AGENT_PID.store(status.pid, Ordering::SeqCst);
    }
}

fn agent_pid_or_pipe_alive() -> bool {
    let pid = AGENT_PID.load(Ordering::SeqCst);
    if pid > 0 {
        return nexlock_core::windows::process_monitor::process_alive(pid);
    }
    agent_running()
}

fn ensure_agent_running() {
    let ui_elevated = nexlock_core::windows::process_monitor::is_elevated();
    if let Ok(AgentResponse::Status { status }) =
        pipe::request_timeout(&AgentRequest::Status, AGENT_TIMEOUT)
    {
        if status.elevated || !ui_elevated {
            return;
        }
        // Desktop app is elevated while the agent is still unelevated: shut it
        // down so the replacement inherits administrator rights.
        shutdown_agent_and_wait();
    }

    if startup::elevated_task_installed() && startup::start_elevated_task().is_ok() {
        for _ in 0..25 {
            std::thread::sleep(Duration::from_millis(100));
            if agent_running() {
                return;
            }
        }
    }

    spawn_agent_process();
}

fn trigger_sync(app: &AppHandle, force: bool) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let status = cloud::status(&state.core);
    if !status.enabled || !status.signed_in {
        return;
    }
    if !force && cloud::backoff_remaining_seconds(&state.core) > 0 {
        return;
    }
    if SYNC_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let core = state.core.clone();
    let handle = app.clone();
    std::thread::spawn(move || {
        let result = cloud::sync_now(&core, force);
        SYNC_RUNNING.store(false, Ordering::SeqCst);
        let _ = handle.emit("cloud-sync", &result);
    });
}

/// Called after local mutations that may have queued sync events. Never blocks
/// and never contacts the server while offline / in backoff.
fn maybe_sync(app: &AppHandle) {
    trigger_sync(app, false);
}

// ---------------------------------------------------------------------------
// Lock prompt window
// ---------------------------------------------------------------------------

fn show_lock_prompt_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("lock-prompt") {
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }
    if let Ok(win) = tauri::WebviewWindowBuilder::new(
        app,
        "lock-prompt",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("NEXLOCK")
    .inner_size(420.0, 380.0)
    .resizable(false)
    .maximizable(false)
    .minimizable(false)
    .center()
    .always_on_top(true)
    .skip_taskbar(true)
    .build()
    {
        // Dismiss any active pending prompt when the user closes the window
        // via the native X button or Alt+F4 (instead of the Cancel button).
        win.on_window_event(|event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                std::thread::spawn(|| {
                    if let Ok(AgentResponse::Pending { prompt: Some(p) }) =
                        pipe::request_timeout(&AgentRequest::GetPending, AGENT_TIMEOUT)
                    {
                        let _ = pipe::request_timeout(
                            &AgentRequest::DismissPrompt {
                                request_id: p.request_id,
                            },
                            AGENT_TIMEOUT,
                        );
                    }
                });
            }
        });
    }
}

fn parse_lock_prompt_args(args: &[String]) -> bool {
    args.iter().any(|a| a == "--lock-prompt")
}

fn parse_uninstall_auth_args(args: &[String]) -> bool {
    args.iter().any(|a| a == "--uninstall-auth")
}

fn show_uninstall_auth_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("uninstall-auth") {
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }
    let _ = tauri::WebviewWindowBuilder::new(
        app,
        "uninstall-auth",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("Uninstall NEXLOCK - Verify identity")
    .inner_size(430.0, 480.0)
    .resizable(false)
    .maximizable(false)
    .minimizable(false)
    .center()
    .always_on_top(true)
    .build();
}

#[tauri::command]
fn uninstall_auth_info(state: State<'_, AppState>) -> CmdResult<UninstallAuthInfo> {
    authentication_service::uninstall_auth_info(&state.core).map_err(err)
}

#[tauri::command]
fn uninstall_send_email_code(state: State<'_, AppState>) -> CmdResult<EmailVerificationResult> {
    authentication_service::send_uninstall_email_code(&state.core).map_err(err)
}

#[tauri::command]
fn uninstall_verify(
    app: AppHandle,
    state: State<'_, AppState>,
    method: String,
    credential: String,
    totp: Option<String>,
    recovery_code: Option<String>,
    email_code: Option<String>,
) -> CmdResult<()> {
    authentication_service::authorize_uninstall(
        &state.core,
        &method,
        &credential,
        totp.as_deref(),
        recovery_code.as_deref(),
        email_code.as_deref(),
    )
    .map_err(err)?;
    UNINSTALL_AUTHORIZED.store(true, Ordering::SeqCst);
    app.exit(0);
    Ok(())
}

fn show_quit_auth_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("quit-auth") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        return;
    }
    let _ = tauri::WebviewWindowBuilder::new(
        app,
        "quit-auth",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("Quit NEXLOCK - Verify identity")
    .inner_size(430.0, 440.0)
    .resizable(false)
    .maximizable(false)
    .minimizable(false)
    .center()
    .always_on_top(true)
    .build();
}

#[tauri::command]
fn quit_verify(
    app: AppHandle,
    state: State<'_, AppState>,
    method: String,
    credential: String,
    totp: Option<String>,
    recovery_code: Option<String>,
) -> CmdResult<()> {
    authentication_service::authorize_quit(
        &state.core,
        &method,
        &credential,
        totp.as_deref(),
        recovery_code.as_deref(),
    )
    .map_err(err)?;
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
    let _ = pipe::request_timeout(&AgentRequest::IntentionalUiExit, AGENT_TIMEOUT);
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn quit_cancel(app: AppHandle) {
    if let Some(win) = app.get_webview_window("quit-auth") {
        let _ = win.close();
    }
}

#[tauri::command]
fn uninstall_cancel(app: AppHandle) {
    UNINSTALL_AUTHORIZED.store(false, Ordering::SeqCst);
    app.exit(1);
}

// ---------------------------------------------------------------------------
// Commands: bootstrap / session
// ---------------------------------------------------------------------------

#[tauri::command]
fn bootstrap(state: State<'_, AppState>) -> CmdResult<BootstrapState> {
    let mut b = authentication_service::bootstrap(&state.core, APP_VERSION).map_err(err)?;
    b.hello_available = windows_hello::is_available();
    b.agent_running = agent_running();
    Ok(b)
}

#[tauri::command]
fn lockout_status(state: State<'_, AppState>) -> i64 {
    let st = authentication_service::primary_lockout(&state.core);
    if st.locked {
        st.seconds_remaining.max(0)
    } else {
        0
    }
}

#[tauri::command]
fn reset_lockout(state: State<'_, AppState>, method: String, code: String) -> CmdResult<()> {
    authentication_service::reset_lockout_with_factor(&state.core, &method, &code).map_err(err)
}

#[tauri::command]
fn login(
    app: AppHandle,
    state: State<'_, AppState>,
    method: String,
    credential: String,
    totp: Option<String>,
) -> CmdResult<LoginResult> {
    let result = authentication_service::login(
        &state.core,
        &method,
        &credential,
        totp.as_deref(),
        "unlock_screen",
        "Windows desktop",
    )
    .map_err(err)?;
    state.set_session(result.session_token.clone(), 1, result.email.clone());
    // Resolve the real user id from the validated session token.
    if let Ok(Some((session, user))) =
        authentication_service::validate_session(&state.core, &result.session_token)
    {
        state.set_session(result.session_token.clone(), user.id, result.email.clone());
        let _ = session;
    }
    let _ = app.emit("session-changed", true);
    Ok(result)
}

#[tauri::command]
fn logout(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    state.clear_session();
    let _ = app.emit("session-changed", false);
    Ok(())
}

#[tauri::command]
fn set_public_theme(
    state: State<'_, AppState>,
    theme: String,
    accent: Option<String>,
) -> CmdResult<PublicSettings> {
    account_service::set_public_theme(&state.core, &theme, accent.as_deref()).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: registration / email verification
// ---------------------------------------------------------------------------

#[tauri::command]
fn register(
    state: State<'_, AppState>,
    email: String,
    password: String,
    confirm_password: String,
) -> CmdResult<RegisterResult> {
    let res = email_verify::register(&state.core, &email, &password, &confirm_password).map_err(err)?;
    // Automatically enable "Start agent with Windows" after registration so
    // protection runs on sign-in right away (user can toggle it off anytime
    // in Protection).
    let agent = agent_exe_path();
    if agent.is_file() {
        let _ = startup::set_agent_autostart(true, &agent);
    }
    Ok(res)
}

#[tauri::command]
fn resend_verification(state: State<'_, AppState>) -> CmdResult<EmailVerificationResult> {
    email_verify::resend_verification(&state.core).map_err(err)
}

#[tauri::command]
fn verify_email(state: State<'_, AppState>, code: String) -> CmdResult<VerifyEmailResult> {
    email_verify::verify_email(&state.core, &code).map_err(err)
}

#[tauri::command]
fn verify_email_link(state: State<'_, AppState>, token: String) -> CmdResult<VerifyEmailResult> {
    email_verify::verify_email_link(&state.core, &token).map_err(err)
}

#[tauri::command]
fn begin_email_change(
    state: State<'_, AppState>,
    reauth: ReauthInput,
    new_email: String,
) -> CmdResult<ChangeEmailStartResult> {
    let user_id = uid(&state)?;
    email_verify::begin_email_change(&state.core, user_id, &reauth, &new_email).map_err(err)
}

#[tauri::command]
fn resend_email_change(state: State<'_, AppState>) -> CmdResult<ChangeEmailStartResult> {
    let user_id = uid(&state)?;
    email_verify::resend_email_change(&state.core, user_id).map_err(err)
}

#[tauri::command]
fn verify_email_change(
    state: State<'_, AppState>,
    code: String,
) -> CmdResult<VerifyEmailResult> {
    let user_id = uid(&state)?;
    email_verify::verify_email_change_code(&state.core, user_id, &code).map_err(err)
}

#[tauri::command]
fn verify_email_change_link(
    state: State<'_, AppState>,
    token: String,
) -> CmdResult<VerifyEmailResult> {
    uid(&state)?;
    email_verify::verify_email_change_link(&state.core, &token).map_err(err)
}

#[tauri::command]
fn cancel_email_change(state: State<'_, AppState>) -> CmdResult<()> {
    let user_id = uid(&state)?;
    email_verify::cancel_email_change(&state.core, user_id).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: recovery
// ---------------------------------------------------------------------------

#[tauri::command]
fn recovery_start(state: State<'_, AppState>, email: String) -> CmdResult<RecoveryStartResult> {
    recovery_service::start(&state.core, &email).map_err(err)
}

#[tauri::command]
fn recovery_resend_cooldown(state: State<'_, AppState>) -> CmdResult<i64> {
    recovery_service::resend_cooldown(&state.core).map_err(err)
}

#[tauri::command]
fn recovery_verify_email(
    state: State<'_, AppState>,
    email: String,
    code: String,
) -> CmdResult<RecoveryFlowState> {
    recovery_service::verify_email_code(&state.core, &email, &code).map_err(err)
}

#[tauri::command]
fn recovery_verify_email_link(
    state: State<'_, AppState>,
    token: String,
) -> CmdResult<RecoveryFlowState> {
    recovery_service::verify_email_link(&state.core, &token).map_err(err)
}

#[tauri::command]
fn recovery_inspect(
    state: State<'_, AppState>,
    flow_token: String,
) -> CmdResult<RecoveryFlowInfo> {
    recovery_service::inspect_flow(&state.core, &flow_token).map_err(err)
}

#[tauri::command]
fn recovery_verify_totp(
    state: State<'_, AppState>,
    flow_token: String,
    code: String,
) -> CmdResult<RecoveryFlowInfo> {
    recovery_service::verify_mfa_totp(&state.core, &flow_token, &code).map_err(err)
}

#[tauri::command]
fn recovery_verify_recovery_code(
    state: State<'_, AppState>,
    flow_token: String,
    code: String,
) -> CmdResult<RecoveryFlowInfo> {
    recovery_service::verify_mfa_recovery_code(&state.core, &flow_token, &code).map_err(err)
}

#[tauri::command]
fn recovery_complete(
    state: State<'_, AppState>,
    flow_token: String,
    new_password: String,
    confirm_password: String,
) -> CmdResult<()> {
    recovery_service::complete(&state.core, &flow_token, &new_password, &confirm_password)
        .map_err(err)
}

#[tauri::command]
fn recovery_cancel(state: State<'_, AppState>, flow_token: String) -> CmdResult<()> {
    recovery_service::cancel(&state.core, &flow_token).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: account / auth methods
// ---------------------------------------------------------------------------

#[tauri::command]
fn change_password(
    state: State<'_, AppState>,
    input: PasswordChangeInput,
) -> CmdResult<()> {
    let user_id = uid(&state)?;
    let sid = state.current_session_id();
    account_service::change_password(&state.core, user_id, sid, &input).map_err(err)
}

#[tauri::command]
fn set_pin(state: State<'_, AppState>, input: PinSetupInput) -> CmdResult<()> {
    let user_id = uid(&state)?;
    account_service::set_pin(&state.core, user_id, &input).map_err(err)
}

#[tauri::command]
fn remove_pin(state: State<'_, AppState>, reauth: ReauthInput) -> CmdResult<()> {
    let user_id = uid(&state)?;
    account_service::remove_pin(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn enable_hello(state: State<'_, AppState>, reauth: ReauthInput) -> CmdResult<()> {
    let user_id = uid(&state)?;
    account_service::enable_hello(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn disable_hello(state: State<'_, AppState>, reauth: ReauthInput) -> CmdResult<()> {
    let user_id = uid(&state)?;
    account_service::disable_hello(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn hello_availability() -> bool {
    windows_hello::is_available()
}

#[tauri::command]
fn password_strength(password: String) -> nexlock_core::security::password::PasswordStrength {
    nexlock_core::security::password::password_strength(&password)
}

#[tauri::command]
fn app_icon_data(state: State<'_, AppState>, app_id: i64) -> Option<String> {
    use base64::Engine;
    let authorized = uid(&state).is_ok()
        || matches!(
            pipe::request_timeout(&AgentRequest::GetPending, AGENT_TIMEOUT),
            Ok(AgentResponse::Pending { prompt: Some(p) }) if p.app_id == app_id
        );
    if !authorized {
        return None;
    }
    let path = if app_id == -1 {
        let windir = std::env::var_os("WINDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let tm = windir.join("System32").join("Taskmgr.exe");
        protection_service::ensure_icon(&state.core, &tm.to_string_lossy())?
    } else {
        let app = protection_service::get_app(&state.core, app_id).ok()?;
        app.icon_path
            .filter(|p| std::path::Path::new(p).is_file())
            .or_else(|| protection_service::ensure_icon(&state.core, &app.exe_path))?
    };
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() > 2 * 1024 * 1024 {
        return None;
    }
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

/// Load a cached icon PNG strictly from `<data_dir>/icons/` (used by the
/// "Scan installed applications" dialog before apps are added to protection).
#[tauri::command]
fn icon_data_by_path(state: State<'_, AppState>, icon_path: String) -> Option<String> {
    use base64::Engine;
    use std::path::Path;
    uid(&state).ok()?;
    let icons_dir = state.core.data_dir.join("icons").canonicalize().ok()?;
    let target = Path::new(&icon_path).canonicalize().ok()?;
    if target.parent() != Some(icons_dir.as_path()) {
        return None;
    }
    let is_png = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("png"))
        .unwrap_or(false);
    if !is_png {
        return None;
    }
    let bytes = std::fs::read(&target).ok()?;
    if bytes.len() > 2 * 1024 * 1024 {
        return None;
    }
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

#[tauri::command]
fn verify_hello_now(app: AppHandle) -> CmdResult<bool> {
    let ok = windows_hello::request_verification("Verify it's you for NEXLOCK");
    let _ = app.emit("hello-verified", ok);
    Ok(ok)
}

#[tauri::command]
fn list_sessions(state: State<'_, AppState>) -> CmdResult<Vec<SessionRow>> {
    let user_id = uid(&state)?;
    let sid = state.current_session_id();
    authentication_service::list_sessions(&state.core, user_id, sid).map_err(err)
}

#[tauri::command]
fn revoke_session(state: State<'_, AppState>, session_id: i64) -> CmdResult<()> {
    let user_id = uid(&state)?;
    authentication_service::revoke_session(&state.core, user_id, session_id).map_err(err)
}

#[tauri::command]
fn revoke_other_sessions(state: State<'_, AppState>) -> CmdResult<usize> {
    let user_id = uid(&state)?;
    let sid = state
        .current_session_id()
        .ok_or_else(|| "Your session has ended. Unlock NEXLOCK again.".to_string())?;
    authentication_service::revoke_other_sessions(&state.core, user_id, sid).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: MFA
// ---------------------------------------------------------------------------

#[tauri::command]
fn mfa_status(state: State<'_, AppState>) -> CmdResult<MfaStatus> {
    let user_id = uid(&state)?;
    mfa_service::status(&state.core, user_id).map_err(err)
}

#[tauri::command]
fn mfa_begin_enrollment(state: State<'_, AppState>, reauth: ReauthInput) -> CmdResult<MfaEnrollment> {
    let user_id = uid(&state)?;
    mfa_service::begin_enrollment(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn mfa_begin_replace(state: State<'_, AppState>, reauth: ReauthInput) -> CmdResult<MfaEnrollment> {
    let user_id = uid(&state)?;
    mfa_service::begin_replace(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn mfa_cancel_enrollment(state: State<'_, AppState>) -> CmdResult<()> {
    let user_id = uid(&state)?;
    mfa_service::cancel_enrollment(&state.core, user_id).map_err(err)
}

#[tauri::command]
fn mfa_confirm_enrollment(state: State<'_, AppState>, code: String) -> CmdResult<MfaConfirmResult> {
    let user_id = uid(&state)?;
    mfa_service::confirm_enrollment(&state.core, user_id, &code).map_err(err)
}

#[tauri::command]
fn mfa_disable(state: State<'_, AppState>, reauth: ReauthInput) -> CmdResult<()> {
    let user_id = uid(&state)?;
    mfa_service::disable_mfa(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn mfa_regenerate_recovery_codes(
    state: State<'_, AppState>,
    reauth: ReauthInput,
) -> CmdResult<RecoveryCodesResult> {
    let user_id = uid(&state)?;
    mfa_service::regenerate_recovery_codes(&state.core, user_id, &reauth).map_err(err)
}

#[tauri::command]
fn mfa_recovery_history(
    state: State<'_, AppState>,
) -> CmdResult<Vec<RecoveryCodeHistoryItem>> {
    let user_id = uid(&state)?;
    mfa_service::recovery_code_history(&state.core, user_id).map_err(err)
}

#[tauri::command]
fn mfa_events(state: State<'_, AppState>, limit: Option<i64>) -> CmdResult<Vec<SecurityEvent>> {
    let user_id = uid(&state)?;
    mfa_service::mfa_events(&state.core, user_id, limit.unwrap_or(20).clamp(1, 100)).map_err(err)
}

#[tauri::command]
fn mfa_totp_remaining() -> u64 {
    mfa_service::totp_seconds_remaining()
}

// ---------------------------------------------------------------------------
// Commands: settings / SMTP
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> CmdResult<AppSettings> {
    uid(&state)?;
    Ok(account_service::get_settings(&state.core))
}

#[tauri::command]
fn update_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
    reauth: Option<ReauthInput>,
) -> CmdResult<AppSettings> {
    let user_id = uid(&state)?;
    let before = account_service::get_settings(&state.core);
    let saved =
        account_service::update_settings(&state.core, user_id, &settings, reauth.as_ref()).map_err(err)?;
    if saved.start_with_windows != before.start_with_windows {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        startup::set_start_with_windows(saved.start_with_windows, &exe).map_err(err)?;
    }
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    Ok(saved)
}

#[tauri::command]
fn set_sidebar_collapsed(state: State<'_, AppState>, collapsed: bool) -> CmdResult<()> {
    account_service::set_sidebar_collapsed(&state.core, collapsed).map_err(err)
}

#[tauri::command]
fn get_smtp_settings(state: State<'_, AppState>) -> CmdResult<SmtpSettingsPublic> {
    uid(&state)?;
    Ok(smtp::public_smtp_settings(&state.core))
}

#[tauri::command]
fn save_smtp_settings(
    state: State<'_, AppState>,
    input: SmtpSettingsInput,
) -> CmdResult<SmtpSettingsPublic> {
    uid(&state)?;
    smtp::save_smtp_settings(&state.core, &input).map_err(err)
}

#[tauri::command]
fn test_smtp(state: State<'_, AppState>) -> CmdResult<serde_json::Value> {
    let user_id = uid(&state)?;
    let out = email_service::send_test_email(&state.core, user_id).map_err(err)?;
    Ok(serde_json::json!({ "sent": out.sent, "error": out.error }))
}

#[tauri::command]
fn get_smtp_onboarding(state: State<'_, AppState>) -> CmdResult<SmtpSettingsPublic> {
    if !smtp::can_manage_smtp_onboarding(&state.core) && uid(&state).is_err() {
        return Err("Unlock NEXLOCK to view SMTP settings.".into());
    }
    Ok(smtp::public_smtp_settings(&state.core))
}

#[tauri::command]
fn save_smtp_onboarding(
    state: State<'_, AppState>,
    input: SmtpSettingsInput,
) -> CmdResult<SmtpSettingsPublic> {
    if !smtp::can_configure_smtp_onboarding(&state.core) && uid(&state).is_err() {
        return Err("SMTP is already configured. Unlock NEXLOCK to change it.".into());
    }
    smtp::save_smtp_settings(&state.core, &input).map_err(err)
}

#[tauri::command]
fn test_smtp_onboarding(state: State<'_, AppState>) -> CmdResult<serde_json::Value> {
    if !smtp::can_manage_smtp_onboarding(&state.core) && uid(&state).is_err() {
        return Err("Unlock NEXLOCK to send a test email.".into());
    }
    let out = smtp::send_onboarding_test_email(&state.core).map_err(err)?;
    Ok(serde_json::json!({ "sent": out.sent, "error": out.error }))
}

#[tauri::command]
fn skip_smtp_setup(state: State<'_, AppState>) -> CmdResult<()> {
    if !smtp::can_manage_smtp_onboarding(&state.core) && uid(&state).is_err() {
        return Err("Unlock NEXLOCK to change email preferences.".into());
    }
    if !smtp::smtp_configured(&state.core) {
        smtp::set_smtp_skipped(&state.core, true).map_err(err)?;
    }
    Ok(())
}

#[tauri::command]
fn get_notification_prefs(state: State<'_, AppState>) -> CmdResult<NotificationPrefs> {
    let user_id = uid(&state)?;
    let conn = state.core.db.lock();
    repo::get_notification_prefs(&conn, user_id).map_err(err)
}

#[tauri::command]
fn save_notification_prefs(
    state: State<'_, AppState>,
    prefs: NotificationPrefs,
) -> CmdResult<NotificationPrefs> {
    let user_id = uid(&state)?;
    let conn = state.core.db.lock();
    repo::save_notification_prefs(&conn, user_id, &prefs).map_err(err)?;
    repo::get_notification_prefs(&conn, user_id).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: applications & protection
// ---------------------------------------------------------------------------

#[tauri::command]
fn list_apps(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<i64>,
) -> CmdResult<Vec<ProtectedApp>> {
    uid(&state)?;
    let apps = protection_service::list_apps(&state.core, profile_id).map_err(err)?;
    let _ = app;
    Ok(apps)
}

#[tauri::command]
async fn scan_apps(state: State<'_, AppState>) -> CmdResult<Vec<DiscoveredApp>> {
    uid(&state)?;
    let core = state.core.clone();
    tauri::async_runtime::spawn_blocking(move || {
        protection_service::scan_installed(&core).map_err(err)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn add_app(app: AppHandle, state: State<'_, AppState>, input: AddAppInput) -> CmdResult<ProtectedApp> {
    let user_id = uid(&state)?;
    let result = protection_service::add_app(&state.core, user_id, &input).map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn add_discovered_apps(
    app: AppHandle,
    state: State<'_, AppState>,
    inputs: Vec<AddAppInput>,
) -> CmdResult<Vec<ProtectedApp>> {
    let user_id = uid(&state)?;
    let result =
        protection_service::add_discovered_apps(&state.core, user_id, &inputs).map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn remove_app(
    app: AppHandle,
    state: State<'_, AppState>,
    app_id: i64,
    reauth: ReauthInput,
) -> CmdResult<()> {
    let user_id = uid(&state)?;
    protection_service::remove_app(&state.core, user_id, app_id, &reauth).map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(())
}

#[tauri::command]
fn set_app_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    app_id: i64,
    enabled: bool,
    reauth: ReauthInput,
) -> CmdResult<ProtectedApp> {
    let user_id = uid(&state)?;
    let result = protection_service::set_app_enabled(&state.core, user_id, app_id, enabled, Some(&reauth))
        .map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn update_app(
    app: AppHandle,
    state: State<'_, AppState>,
    app_id: i64,
    input: AddAppInput,
    reauth: Option<ReauthInput>,
) -> CmdResult<ProtectedApp> {
    let user_id = uid(&state)?;
    let _ = reauth;
    let existing = protection_service::get_app(&state.core, app_id).map_err(err)?;
    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(existing.name.as_str())
        .to_string();
    let category = input
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or(existing.category.as_str())
        .to_string();
    let result = protection_service::update_app(&state.core, user_id, app_id, &name, &category, None)
        .map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn get_app_rule(
    state: State<'_, AppState>,
    app_id: i64,
    profile_id: Option<i64>,
) -> CmdResult<AppRule> {
    uid(&state)?;
    protection_service::get_app_rule(&state.core, app_id, profile_id).map_err(err)
}

#[tauri::command]
fn save_rule(
    app: AppHandle,
    state: State<'_, AppState>,
    app_id: i64,
    input: RuleInput,
    profile_id: Option<i64>,
    reauth: Option<ReauthInput>,
) -> CmdResult<AppRule> {
    let user_id = uid(&state)?;
    let pid = match profile_id {
        Some(id) => id,
        None => {
            let conn = state.core.db.lock();
            repo::get_active_profile_id(&conn).map_err(err)?
        }
    };
    let reauth = reauth.ok_or_else(|| {
        "Confirm your identity to change protection rules.".to_string()
    })?;
    let result = protection_service::save_rule(&state.core, user_id, app_id, pid, &input, &reauth)
        .map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn list_profiles(state: State<'_, AppState>) -> CmdResult<Vec<Profile>> {
    uid(&state)?;
    protection_service::list_profiles(&state.core).map_err(err)
}

#[tauri::command]
fn create_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    input: ProfileInput,
    reauth: ReauthInput,
) -> CmdResult<Profile> {
    let user_id = uid(&state)?;
    let result = protection_service::create_profile(&state.core, user_id, &input, &reauth).map_err(err)?;
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn update_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: i64,
    input: ProfileInput,
    reauth: ReauthInput,
) -> CmdResult<Profile> {
    let user_id = uid(&state)?;
    let result = protection_service::update_profile(&state.core, user_id, profile_id, &input, &reauth)
        .map_err(err)?;
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn delete_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: i64,
    reauth: ReauthInput,
) -> CmdResult<()> {
    let user_id = uid(&state)?;
    protection_service::delete_profile(&state.core, user_id, profile_id, &reauth).map_err(err)?;
    maybe_sync(&app);
    Ok(())
}

#[tauri::command]
fn set_active_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: i64,
    reauth: ReauthInput,
) -> CmdResult<Profile> {
    let user_id = uid(&state)?;
    let result = protection_service::set_active_profile(&state.core, user_id, profile_id, &reauth)
        .map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(result)
}

#[tauri::command]
fn pause_protection(
    app: AppHandle,
    state: State<'_, AppState>,
    reauth: ReauthInput,
) -> CmdResult<()> {
    let user_id = uid(&state)?;
    protection_service::pause_protection(&state.core, user_id, &reauth).map_err(err)?;
    maybe_sync(&app);
    Ok(())
}

#[tauri::command]
fn resume_protection(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    let user_id = uid(&state)?;
    protection_service::resume_protection(&state.core, user_id).map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::Reload, AGENT_TIMEOUT);
    maybe_sync(&app);
    Ok(())
}

#[tauri::command]
fn lock_all(state: State<'_, AppState>) -> CmdResult<()> {
    let user_id = state.user_id().ok();
    protection_service::lock_all(&state.core, user_id).map_err(err)?;
    let _ = pipe::request_timeout(&AgentRequest::LockAll, AGENT_TIMEOUT);
    Ok(())
}

// ---------------------------------------------------------------------------
// Commands: dashboard, events, notifications
// ---------------------------------------------------------------------------

#[tauri::command]
fn dashboard(state: State<'_, AppState>) -> CmdResult<DashboardSummary> {
    let user_id = uid(&state)?;
    let agent = agent_status_quiet();
    let running = agent.is_some();
    let paused = agent.as_ref().map(|a| a.paused).unwrap_or(false)
        || protection_service::is_protection_paused(&state.core);
    let elevated = agent.as_ref().map(|a| a.elevated).unwrap_or(false);
    monitoring_service::dashboard_summary(&state.core, user_id, running, paused, elevated).map_err(err)
}

#[tauri::command]
fn list_events(state: State<'_, AppState>, filter: EventFilter) -> CmdResult<EventPage> {
    uid(&state)?;
    monitoring_service::list_events(&state.core, &filter).map_err(err)
}

#[tauri::command]
fn event_counts(state: State<'_, AppState>) -> CmdResult<EventCounts> {
    uid(&state)?;
    monitoring_service::event_counts(&state.core).map_err(err)
}

#[tauri::command]
fn export_events(
    state: State<'_, AppState>,
    filter: EventFilter,
    format: String,
) -> CmdResult<String> {
    uid(&state)?;
    monitoring_service::export_events(&state.core, &filter, &format).map_err(err)
}

#[tauri::command]
fn list_notifications(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> CmdResult<Vec<InAppNotification>> {
    let user_id = uid(&state)?;
    notification_service::list_in_app(&state.core, user_id, limit.unwrap_or(100).clamp(1, 300)).map_err(err)
}

#[tauri::command]
fn unread_notifications(state: State<'_, AppState>) -> CmdResult<i64> {
    let user_id = uid(&state)?;
    notification_service::unread_count(&state.core, user_id).map_err(err)
}

#[tauri::command]
fn mark_notifications_read(state: State<'_, AppState>) -> CmdResult<()> {
    let user_id = uid(&state)?;
    notification_service::mark_all_read(&state.core, user_id).map_err(err)
}

#[tauri::command]
fn email_log(state: State<'_, AppState>, limit: Option<i64>) -> CmdResult<Vec<EmailNotificationRow>> {
    uid(&state)?;
    email_service::email_log(&state.core, limit.unwrap_or(50).clamp(1, 200)).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: agent
// ---------------------------------------------------------------------------

#[tauri::command]
fn agent_status() -> Option<AgentStatus> {
    agent_status_quiet()
}

#[tauri::command]
fn agent_start() -> CmdResult<AgentStatus> {
    ensure_agent_running();
    agent_status_quiet().ok_or_else(|| "The NEXLOCK agent could not be started.".to_string())
}

#[tauri::command]
fn agent_get_pending() -> CmdResult<Option<LockPromptInfo>> {
    match pipe::request_timeout(&AgentRequest::GetPending, AGENT_TIMEOUT) {
        Ok(AgentResponse::Pending { prompt }) => Ok(prompt),
        Ok(AgentResponse::Error { message }) => Err(message),
        _ => Ok(None),
    }
}

#[tauri::command]
fn agent_submit_unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
    method: String,
    credential: String,
    totp: Option<String>,
) -> CmdResult<UnlockResult> {
    let _ = &state;
    let resp = pipe::request_timeout(
        &AgentRequest::SubmitUnlock {
            request_id,
            method,
            credential,
            totp,
        },
        Duration::from_secs(10),
    )
    .map_err(|e| format!("The NEXLOCK agent is not available: {e}"))?;
    match resp {
        AgentResponse::Unlock { result } => {
            if result.ok {
                maybe_sync(&app);
            }
            Ok(result)
        }
        AgentResponse::Error { message } => Err(message),
        _ => Err("Unexpected response from the agent.".into()),
    }
}

#[tauri::command]
fn agent_dismiss_prompt(request_id: String) -> CmdResult<()> {
    match pipe::request_timeout(&AgentRequest::DismissPrompt { request_id }, AGENT_TIMEOUT) {
        Ok(AgentResponse::Ok) => Ok(()),
        Ok(AgentResponse::Error { message }) => Err(message),
        _ => Err("The NEXLOCK agent is not available.".into()),
    }
}

#[tauri::command]
fn agent_set_autostart(enabled: bool) -> CmdResult<()> {
    let path = agent_exe_path();
    if enabled && !path.is_file() {
        return Err(format!("The agent executable was not found at {}.", path.display()));
    }
    startup::set_agent_autostart(enabled, &path).map_err(err)
}

struct AgentSwitchingGuard;
impl AgentSwitchingGuard {
    fn enter() -> Self {
        AGENT_SWITCHING.store(true, Ordering::SeqCst);
        Self
    }
}
impl Drop for AgentSwitchingGuard {
    fn drop(&mut self) {
        AGENT_SWITCHING.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
async fn agent_install_elevated(state: State<'_, AppState>) -> CmdResult<String> {
    let path = agent_exe_path();
    if !path.is_file() {
        return Err(format!("The agent executable was not found at {}.", path.display()));
    }
    let data_dir = state.core.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = AgentSwitchingGuard::enter();
        if nexlock_core::windows::process_monitor::is_elevated() {
            shutdown_agent_and_wait();
            let msg = startup::install_elevated_task_with_data_dir(&path, &data_dir).map_err(err)?;
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(100));
                if agent_running() {
                    break;
                }
            }
            register_tray_pid();
            return Ok(msg);
        }
        let ui_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args = format!(
            "--install-elevated-task --agent-exe \"{}\" --data-dir \"{}\"",
            path.to_string_lossy(),
            data_dir.to_string_lossy(),
        );
        let code = startup::run_elevated_and_wait(&ui_exe, &args, true)?;
        if code != 0 {
            return Err(format!(
                "The elevated agent task could not be created (exit code {code})."
            ));
        }
        register_tray_pid();
        Ok("Elevated agent task installed and started.".into())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn agent_remove_elevated() -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(|| {
        let _guard = AgentSwitchingGuard::enter();
        if nexlock_core::windows::process_monitor::is_elevated() {
            startup::remove_elevated_task().map_err(err)?;
            shutdown_agent_and_wait();
            spawn_agent_process();
            register_tray_pid();
            return Ok(());
        }
        let ui_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let code = startup::run_elevated_and_wait(&ui_exe, "--remove-elevated-task", true)?;
        if code != 0 {
            return Err(format!(
                "Could not remove the elevated agent task (exit code {code})."
            ));
        }
        spawn_agent_process();
        register_tray_pid();
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn guard_service_install() -> CmdResult<String> {
    let path = service_exe_path();
    if !path.is_file() {
        return Err(format!(
            "The watchdog service executable was not found at {}.",
            path.display()
        ));
    }
    tauri::async_runtime::spawn_blocking(move || {
        if nexlock_core::windows::process_monitor::is_elevated() {
            return startup::install_guard_service(&path).map_err(err);
        }
        let ui_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args = format!("--install-guard-service --service-exe \"{}\"", path.to_string_lossy());
        let code = startup::run_elevated_and_wait(&ui_exe, &args, true)?;
        if code != 0 {
            return Err(format!(
                "Could not install the Windows Guard Service (exit code {code})."
            ));
        }
        Ok("Windows Guard Service installed and running.".into())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn guard_service_remove() -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(|| {
        if nexlock_core::windows::process_monitor::is_elevated() {
            return startup::remove_guard_service().map_err(err);
        }
        let ui_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let code = startup::run_elevated_and_wait(&ui_exe, "--remove-guard-service", true)?;
        if code != 0 {
            return Err(format!(
                "Could not remove the Windows Guard Service (exit code {code})."
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn guard_service_start() -> CmdResult<()> {
    tauri::async_runtime::spawn_blocking(|| {
        if nexlock_core::windows::process_monitor::is_elevated() {
            return startup::start_guard_service().map_err(err);
        }
        let ui_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let code = startup::run_elevated_and_wait(&ui_exe, "--start-guard-service", true)?;
        if code != 0 {
            let (_, _, detail) = startup::guard_service_status_detail();
            return Err(format!(
                "Could not start the Windows Guard Service (exit code {code}): {detail}"
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn guard_service_diagnose() -> serde_json::Value {
    let (installed, running, detail) = startup::guard_service_status_detail();
    serde_json::json!({
        "installed": installed,
        "running": running,
        "detail": detail,
    })
}

#[tauri::command]
fn app_elevated() -> bool {
    nexlock_core::windows::process_monitor::is_elevated()
}

#[tauri::command]
async fn relaunch_as_admin(app: AppHandle) -> CmdResult<()> {
    if nexlock_core::windows::process_monitor::is_elevated() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let pid = std::process::id();
    tauri::async_runtime::spawn_blocking(move || {
        let args = format!("--elevated-relaunch --wait-pid {pid}");
        startup::relaunch_elevated(&exe, &args)
    })
    .await
    .map_err(|e| e.to_string())??;
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
    let _ = pipe::request_timeout(&AgentRequest::IntentionalUiExit, AGENT_TIMEOUT);
    app.exit(0);
    Ok(())
}

// ---------------------------------------------------------------------------
// Commands: cloud sync
// ---------------------------------------------------------------------------

#[tauri::command]
fn cloud_status(state: State<'_, AppState>) -> CmdResult<CloudSyncStatus> {
    uid(&state)?;
    Ok(cloud::status(&state.core))
}

#[tauri::command]
fn cloud_set_server(
    state: State<'_, AppState>,
    input: CloudServerInput,
) -> CmdResult<CloudSyncStatus> {
    uid(&state)?;
    cloud::set_server_url(&state.core, &input.server_url).map_err(err)
}

#[tauri::command]
fn cloud_sign_in(
    app: AppHandle,
    state: State<'_, AppState>,
    credentials: CloudCredentials,
) -> CmdResult<CloudSignInResult> {
    uid(&state)?;
    let result = cloud::sign_in(&state.core, &credentials).map_err(err)?;
    trigger_sync(&app, true);
    Ok(result)
}

#[tauri::command]
fn cloud_register(
    app: AppHandle,
    state: State<'_, AppState>,
    credentials: CloudCredentials,
) -> CmdResult<CloudSignInResult> {
    uid(&state)?;
    let result = cloud::register(&state.core, &credentials).map_err(err)?;
    trigger_sync(&app, true);
    Ok(result)
}

#[tauri::command]
fn cloud_sign_out(state: State<'_, AppState>) -> CmdResult<CloudSyncStatus> {
    uid(&state)?;
    cloud::sign_out(&state.core).map_err(err)
}

#[tauri::command]
fn cloud_sync_now(app: AppHandle, state: State<'_, AppState>) -> CmdResult<SyncRunResult> {
    uid(&state)?;
    let core = state.core.clone();
    let result = tauri::async_runtime::block_on(async move {
        tauri::async_runtime::spawn_blocking(move || cloud::sync_now(&core, true))
            .await
            .map_err(|e| e.to_string())
    })?;
    let _ = app.emit("cloud-sync", &result);
    Ok(result)
}

#[tauri::command]
fn cloud_queue(state: State<'_, AppState>, limit: Option<i64>) -> CmdResult<Vec<SyncQueueRow>> {
    uid(&state)?;
    cloud::list_queue(&state.core, limit.unwrap_or(100)).map_err(err)
}

#[tauri::command]
fn cloud_inbox(state: State<'_, AppState>, limit: Option<i64>) -> CmdResult<Vec<CloudInboxItem>> {
    uid(&state)?;
    cloud::list_inbox(&state.core, limit.unwrap_or(100)).map_err(err)
}

// ---------------------------------------------------------------------------
// Commands: system
// ---------------------------------------------------------------------------

#[tauri::command]
fn system_info(state: State<'_, AppState>) -> SystemInfo {
    let data_dir = state.core.data_dir.clone();
    let db_path = data_dir.join("nexlock.db");
    nexlock_core::windows::system_info::system_info(
        &data_dir,
        &db_path,
        APP_VERSION,
        agent_exe_path(),
    )
}

#[tauri::command]
fn camera_available() -> bool {
    nexlock_core::windows::intruder_capture::camera_available()
}

#[tauri::command]
fn intruder_captures(state: State<'_, AppState>) -> CmdResult<Vec<IntruderCapture>> {
    uid(&state)?;
    nexlock_core::windows::intruder_capture::list_captures(&state.core).map_err(err)
}

#[tauri::command]
fn intruder_capture_data(state: State<'_, AppState>, id: String) -> CmdResult<String> {
    uid(&state)?;
    nexlock_core::windows::intruder_capture::read_capture_data_url(&state.core, &id).map_err(err)
}

#[tauri::command]
fn intruder_capture_delete(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    uid(&state)?;
    nexlock_core::windows::intruder_capture::delete_capture(&state.core, &id).map_err(err)
}

#[tauri::command]
fn intruder_captures_clear(state: State<'_, AppState>) -> CmdResult<usize> {
    uid(&state)?;
    nexlock_core::windows::intruder_capture::clear_captures(&state.core).map_err(err)
}

#[tauri::command]
async fn intruder_capture_test(state: State<'_, AppState>) -> CmdResult<IntruderCapture> {
    let user_id = uid(&state)?;
    let data_dir = state.core.data_dir.clone();
    let retention = repo::get_app_settings(&state.core.db.lock()).intruder_retention_limit as usize;
    tauri::async_runtime::spawn_blocking(move || {
        let core = Core::open(&data_dir).map_err(err)?;
        nexlock_core::windows::intruder_capture::capture_and_store(
            &core,
            Some(user_id),
            "Manual camera test",
            retention,
        )
        .map_err(err)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_intruder_capture_onboarding(state: State<'_, AppState>) -> CmdResult<bool> {
    if !smtp::can_manage_smtp_onboarding(&state.core) && uid(&state).is_err() {
        return Err("Unlock NEXLOCK to view intruder capture settings.".into());
    }
    Ok(repo::get_app_settings(&state.core.db.lock()).intruder_capture_enabled)
}

#[tauri::command]
fn set_intruder_capture_onboarding(state: State<'_, AppState>, enabled: bool) -> CmdResult<bool> {
    if !smtp::can_manage_smtp_onboarding(&state.core) && uid(&state).is_err() {
        return Err("Unlock NEXLOCK to change intruder capture settings.".into());
    }
    let conn = state.core.db.lock();
    repo::set_bool(&conn, "intruder_capture_enabled", enabled).map_err(err)?;
    Ok(enabled)
}

#[tauri::command]
async fn intruder_capture_test_email(state: State<'_, AppState>) -> CmdResult<serde_json::Value> {
    let user_id = uid(&state)?;
    let data_dir = state.core.data_dir.clone();
    let retention = repo::get_app_settings(&state.core.db.lock()).intruder_retention_limit as usize;
    tauri::async_runtime::spawn_blocking(move || {
        let core = Core::open(&data_dir).map_err(err)?;
        let (capture, email_sent, email_error) =
            nexlock_core::windows::intruder_capture::capture_and_email_test(
                &core,
                user_id,
                retention,
            )
            .map_err(err)?;
        Ok(serde_json::json!({
            "capture": capture,
            "emailSent": email_sent,
            "emailError": email_error,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn open_support_url() -> CmdResult<()> {
    open_external_url("https://ko-fi.com/kagiyama")
}

#[tauri::command]
fn open_github_url() -> CmdResult<()> {
    open_external_url("https://github.com/KagiyamaKai/NexLock")
}

fn open_external_url(url: &str) -> CmdResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Could not open browser: {e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// App setup
// ---------------------------------------------------------------------------

fn parse_deep_link(url: &str) -> Option<(String, String)> {
    // nexlock://verify-email/<token>, nexlock://recovery/<token>,
    // nexlock://email-change/<token>
    let rest = url.strip_prefix("nexlock://")?;
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let kind = parts.next()?.to_lowercase();
    let token = parts.next()?.to_string();
    Some((kind, token))
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        return;
    }
    let _ = tauri::WebviewWindowBuilder::new(
        app,
        "main",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("NEXLOCK")
    .inner_size(1180.0, 760.0)
    .min_inner_size(960.0, 640.0)
    .center()
    .resizable(true)
    .build();
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let show = MenuItem::with_id(app, "show", "Open NEXLOCK", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock_all", "Lock all protected apps", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit NEXLOCK", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&show, &lock, &PredefinedMenuItem::separator(app)?, &quit],
    )?;

    let mut builder = TrayIconBuilder::with_id("nexlock-tray")
        .tooltip("NEXLOCK")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => {
                show_main_window(app);
            }
            "lock_all" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let _ = protection_service::lock_all(&state.core, None);
                }
                let _ = pipe::request_timeout(&AgentRequest::LockAll, AGENT_TIMEOUT);
            }
            "quit" => {
                // Always require fresh authentication (primary credential +
                // Google Authenticator MFA if enabled) before quitting from the
                // tray whenever a local account exists — even if the dashboard
                // is currently unlocked.
                let has_user = app
                    .try_state::<AppState>()
                    .map(|s| repo::get_user(&s.core.db.lock()).ok().flatten().is_some())
                    .unwrap_or(false);
                if has_user {
                    show_quit_auth_window(app);
                } else {
                    SHUTTING_DOWN.store(true, Ordering::SeqCst);
                    let _ = pipe::request_timeout(&AgentRequest::IntentionalUiExit, AGENT_TIMEOUT);
                    app.exit(0);
                }
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                show_main_window(app);
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

pub fn run() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--install-elevated-task") {
        let agent_path = flag_value(&args, "--agent-exe")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(agent_exe_path);
        let dir = flag_value(&args, "--data-dir")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(nexlock_core::util::data_dir);
        shutdown_agent_and_wait();
        match startup::install_elevated_task_with_data_dir(&agent_path, &dir) {
            Ok(_) => {
                for _ in 0..25 {
                    std::thread::sleep(Duration::from_millis(100));
                    if agent_running() {
                        break;
                    }
                }
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--remove-elevated-task") {
        match startup::remove_elevated_task() {
            Ok(()) => {
                shutdown_agent_and_wait();
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--install-guard-service") {
        let svc_path = flag_value(&args, "--service-exe")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(service_exe_path);
        match startup::install_guard_service(&svc_path) {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--remove-guard-service") {
        let res = if nexlock_core::windows::process_monitor::is_elevated() {
            startup::remove_guard_service().map_err(err)
        } else {
            let ui_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("NEXLOCK.exe"));
            startup::run_elevated_and_wait(&ui_exe, "--remove-guard-service", true)
                .and_then(|c| if c == 0 { Ok(()) } else { Err(format!("exit code {c}")) })
        };
        match res {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--stop-guard-service") {
        let res = if nexlock_core::windows::process_monitor::is_elevated() {
            startup::stop_guard_service().map_err(err)
        } else {
            let ui_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("NEXLOCK.exe"));
            startup::run_elevated_and_wait(&ui_exe, "--stop-guard-service", true)
                .and_then(|c| if c == 0 { Ok(()) } else { Err(format!("exit code {c}")) })
        };
        std::process::exit(if res.is_ok() { 0 } else { 1 });
    }

    if args.iter().any(|a| a == "--start-guard-service") {
        let res = if nexlock_core::windows::process_monitor::is_elevated() {
            startup::start_guard_service().map_err(err)
        } else {
            let ui_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("NEXLOCK.exe"));
            startup::run_elevated_and_wait(&ui_exe, "--start-guard-service", true)
                .and_then(|c| if c == 0 { Ok(()) } else { Err(format!("exit code {c}")) })
        };
        std::process::exit(if res.is_ok() { 0 } else { 1 });
    }

    if args.iter().any(|a| a == "--elevated-relaunch") {
        if let Some(pid) = flag_value(&args, "--wait-pid").and_then(|s| s.parse::<u32>().ok()) {
            startup::wait_for_pid_exit(pid, 5000);
        }
    }

    let data_dir = nexlock_core::util::data_dir();
    let core = match Core::open(&data_dir) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("NEXLOCK could not open its local database: {e}");
            return;
        }
    };
    let state = AppState::new(core.clone());

    let launched_as_prompt = parse_lock_prompt_args(&args);
    let launched_as_uninstall_auth = parse_uninstall_auth_args(&args);
    let start_minimized = args.iter().any(|a| a == "--minimized");

    // If uninstall auth was requested and no local account exists yet, allow immediately.
    if launched_as_uninstall_auth {
        let has_account = repo::get_user(&core.db.lock()).ok().flatten().is_some();
        if !has_account {
            std::process::exit(0);
        }
    }

    let single_instance_core = core.clone();
    let mut builder = tauri::Builder::default();
    // Do NOT forward `--uninstall-auth` through single-instance to an existing
    // `NEXLOCK.exe`, otherwise NSIS ExecWait would immediately return exit code 0.
    if !launched_as_uninstall_auth {
        builder = builder.plugin(tauri_plugin_single_instance::init(move |app, argv, _cwd| {
            let _ = &single_instance_core;
            if parse_lock_prompt_args(&argv) {
                show_lock_prompt_window(app);
            } else {
                show_main_window(app);
            }
        }));
    }
    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_deep_link::init())
        .manage(state)
        .setup(move |app| {
            use tauri_plugin_deep_link::DeepLinkExt;
            let handle = app.handle().clone();

            if launched_as_uninstall_auth {
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.close();
                }
                show_uninstall_auth_window(&handle);
                return Ok(());
            } else if launched_as_prompt {
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.close();
                }
                show_lock_prompt_window(&handle);
            } else {
                build_tray(app)?;
                // When auto-started by Windows with `--minimized`, close the
                // initial WebView2 immediately so NEXLOCK boots silently in
                // the tray at ~10.5 MB private RAM while the agent protects apps.
                if start_minimized {
                    if let Some(main) = app.get_webview_window("main") {
                        let _ = main.close();
                    }
                }
                // Let closing the `main` window destroy its WebView2 instance
                // to release ~200-360 MB of RAM while idle in the tray.
                // `RunEvent::ExitRequested` keeps the tray shell alive when
                // `minimize_to_tray` is enabled, and clicking the tray icon
                // recreates `main` on demand via `show_main_window`.
            }

            // Deep links (nexlock://...)
            let deep_handle = handle.clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    if let Some((kind, token)) = parse_deep_link(url.as_str()) {
                        let _ = deep_handle.emit("deep-link", serde_json::json!({ "kind": kind, "token": token }));
                    }
                }
            });

            // Start the protection agent and a lightweight watchdog + sync loop.
            let loop_handle = handle.clone();
            let is_tray_shell = !launched_as_prompt && !launched_as_uninstall_auth;
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(600));
                ensure_agent_running();
                if is_tray_shell {
                    register_tray_pid();
                }
                let mut tick: u32 = 0;
                loop {
                    std::thread::sleep(Duration::from_millis(200));
                    tick = tick.wrapping_add(1);

                    if is_tray_shell
                        && !SHUTTING_DOWN.load(Ordering::SeqCst)
                        && !AGENT_SWITCHING.load(Ordering::SeqCst)
                        && !agent_pid_or_pipe_alive()
                    {
                        AGENT_PID.store(0, Ordering::SeqCst);
                        if let Some(state) = loop_handle.try_state::<AppState>() {
                            let conn = state.core.db.lock();
                            let user_id = repo::get_user(&conn).ok().flatten().map(|u| u.id);
                            let _ = repo::insert_event(
                                &conn,
                                &repo::NewEvent {
                                    user_id,
                                    event_type: "agent_restarted",
                                    severity: "warning",
                                    description: "Protection agent stopped unexpectedly and was restarted by NEXLOCK.",
                                    app_id: None,
                                    metadata: None,
                                },
                            );
                        }
                        ensure_agent_running();
                        register_tray_pid();
                    }

                    if tick % 150 == 0 {
                        if let Some(state) = loop_handle.try_state::<AppState>() {
                            let status = cloud::status(&state.core);
                            if status.enabled
                                && status.signed_in
                                && (status.pending_events > 0 || status.failed_events > 0)
                                && cloud::backoff_remaining_seconds(&state.core) == 0
                            {
                                trigger_sync(&loop_handle, false);
                            }
                        }
                    }
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            lockout_status,
            reset_lockout,
            uninstall_auth_info,
            uninstall_send_email_code,
            uninstall_verify,
            uninstall_cancel,
            quit_verify,
            quit_cancel,
            login,
            logout,
            set_public_theme,
            register,
            resend_verification,
            verify_email,
            verify_email_link,
            begin_email_change,
            resend_email_change,
            verify_email_change,
            verify_email_change_link,
            cancel_email_change,
            recovery_start,
            recovery_resend_cooldown,
            recovery_verify_email,
            recovery_verify_email_link,
            recovery_inspect,
            recovery_verify_totp,
            recovery_verify_recovery_code,
            recovery_complete,
            recovery_cancel,
            change_password,
            set_pin,
            remove_pin,
            enable_hello,
            disable_hello,
            hello_availability,
            password_strength,
            app_icon_data,
            icon_data_by_path,
            verify_hello_now,
            list_sessions,
            revoke_session,
            revoke_other_sessions,
            mfa_status,
            mfa_begin_enrollment,
            mfa_begin_replace,
            mfa_cancel_enrollment,
            mfa_confirm_enrollment,
            mfa_disable,
            mfa_regenerate_recovery_codes,
            mfa_recovery_history,
            mfa_events,
            mfa_totp_remaining,
            get_settings,
            update_settings,
            set_sidebar_collapsed,
            get_smtp_settings,
            save_smtp_settings,
            test_smtp,
            get_smtp_onboarding,
            save_smtp_onboarding,
            test_smtp_onboarding,
            skip_smtp_setup,
            get_notification_prefs,
            save_notification_prefs,
            list_apps,
            scan_apps,
            add_app,
            add_discovered_apps,
            remove_app,
            set_app_enabled,
            update_app,
            get_app_rule,
            save_rule,
            list_profiles,
            create_profile,
            update_profile,
            delete_profile,
            set_active_profile,
            pause_protection,
            resume_protection,
            lock_all,
            dashboard,
            list_events,
            event_counts,
            export_events,
            list_notifications,
            unread_notifications,
            mark_notifications_read,
            email_log,
            agent_status,
            agent_start,
            agent_get_pending,
            agent_submit_unlock,
            agent_dismiss_prompt,
            agent_set_autostart,
            agent_install_elevated,
            agent_remove_elevated,
            guard_service_install,
            guard_service_remove,
            guard_service_start,
            guard_service_diagnose,
            app_elevated,
            relaunch_as_admin,
            cloud_status,
            cloud_set_server,
            cloud_sign_in,
            cloud_register,
            cloud_sign_out,
            cloud_sync_now,
            cloud_queue,
            cloud_inbox,
            system_info,
            camera_available,
            intruder_captures,
            intruder_capture_data,
            intruder_capture_delete,
            intruder_captures_clear,
            intruder_capture_test,
            intruder_capture_test_email,
            get_intruder_capture_onboarding,
            set_intruder_capture_onboarding,
            open_support_url,
            open_github_url,
        ])
        .build(tauri::generate_context!())
        .expect("error while building NEXLOCK")
        .run(move |app_handle, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if !launched_as_prompt && !launched_as_uninstall_auth && code.is_none() {
                    let minimize = app_handle
                        .try_state::<AppState>()
                        .map(|s| repo::get_app_settings(&s.core.db.lock()).minimize_to_tray)
                        .unwrap_or(false);
                    if minimize || start_minimized {
                        api.prevent_exit();
                    }
                }
            }
        });
    if launched_as_uninstall_auth && !UNINSTALL_AUTHORIZED.load(Ordering::SeqCst) {
        std::process::exit(1);
    }
}
