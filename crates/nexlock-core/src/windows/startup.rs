use std::path::{Path, PathBuf};

use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

use crate::errors::{AppError, AppResult};
use crate::windows::registry;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const UI_VALUE: &str = "NEXLOCK";
const AGENT_VALUE: &str = "NEXLOCK Agent";
pub const ELEVATED_TASK_NAME: &str = "NEXLOCK Agent (Elevated)";

fn quote(path: &Path) -> String {
    format!("\"{}\"", path.to_string_lossy())
}

// ---------------------------------------------------------------------------
// HKCU\...\Run autostart
// ---------------------------------------------------------------------------

pub fn set_start_with_windows(enabled: bool, ui_exe: &Path) -> AppResult<()> {
    if enabled {
        let cmd = format!("{} --minimized", quote(ui_exe));
        registry::set_string(HKEY_CURRENT_USER, RUN_KEY, UI_VALUE, Some(&cmd))
    } else {
        registry::set_string(HKEY_CURRENT_USER, RUN_KEY, UI_VALUE, None)
    }
}

pub fn is_start_with_windows() -> bool {
    registry::get_string(HKEY_CURRENT_USER, RUN_KEY, UI_VALUE).is_some()
}

pub fn set_agent_autostart(enabled: bool, agent_exe: &Path) -> AppResult<()> {
    if enabled {
        registry::set_string(HKEY_CURRENT_USER, RUN_KEY, AGENT_VALUE, Some(&quote(agent_exe)))
    } else {
        registry::set_string(HKEY_CURRENT_USER, RUN_KEY, AGENT_VALUE, None)
    }
}

pub fn is_agent_autostart() -> bool {
    registry::get_string(HKEY_CURRENT_USER, RUN_KEY, AGENT_VALUE).is_some()
}

// ---------------------------------------------------------------------------
// Optional elevated agent via Task Scheduler (requires administrator rights)
// ---------------------------------------------------------------------------

fn run_schtasks(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Could not run schtasks: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else if !stderr.is_empty() {
        Err(stderr)
    } else {
        Err(stdout)
    }
}

fn encode_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Launch `exe` with UAC elevation (`ShellExecuteExW` `"runas"`) and wait for
/// it to exit, returning its process exit code.
pub fn run_elevated_and_wait(exe: &Path, args: &str, hidden: bool) -> Result<u32, String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NO_CONSOLE, SHELLEXECUTEINFOW,
    };

    let file = encode_wide(&exe.to_string_lossy());
    let params = encode_wide(args);
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: if hidden { 0 } else { 1 },
        ..Default::default()
    };

    unsafe {
        if let Err(e) = ShellExecuteExW(&mut sei) {
            if GetLastError() == ERROR_CANCELLED {
                return Err("Administrator permission was cancelled (UAC declined).".into());
            }
            return Err(format!("Administrator elevation failed: {e}"));
        }
        let mut code = 0u32;
        if !sei.hProcess.is_invalid() {
            WaitForSingleObject(sei.hProcess, INFINITE);
            let _ = GetExitCodeProcess(sei.hProcess, &mut code);
            let _ = CloseHandle(sei.hProcess);
        }
        Ok(code)
    }
}

/// Launch `exe` with UAC elevation (`ShellExecuteExW` `"runas"`) without
/// waiting for the elevated process to exit. Returns `Err` if UAC was declined
/// or starting the process failed.
pub fn relaunch_elevated(exe: &Path, args: &str) -> Result<(), String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{GetLastError, ERROR_CANCELLED};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NO_CONSOLE, SHELLEXECUTEINFOW};

    let file = encode_wide(&exe.to_string_lossy());
    let params = encode_wide(args);
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NO_CONSOLE,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: 1,
        ..Default::default()
    };

    unsafe {
        if let Err(e) = ShellExecuteExW(&mut sei) {
            if GetLastError() == ERROR_CANCELLED {
                return Err("Administrator permission was cancelled (UAC declined).".into());
            }
            return Err(format!("Could not start as administrator: {e}"));
        }
    }
    Ok(())
}

/// Wait briefly for another process (`pid`) to exit before continuing. Used
/// during `--elevated-relaunch` so the previous unelevated instance releases
/// the single-instance lock before the new elevated window initializes.
pub fn wait_for_pid_exit(pid: u32, timeout_ms: u32) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            WaitForSingleObject(handle, timeout_ms);
            let _ = CloseHandle(handle);
        }
    }
}

/// Register a logon task with highest privileges. When called without
/// administrator rights, triggers a UAC prompt for `schtasks.exe` unless the
/// caller handles elevation via the NEXLOCK UI executable.
pub fn install_elevated_task(agent_exe: &Path) -> AppResult<String> {
    install_elevated_task_with_data_dir(agent_exe, &crate::util::data_dir())
}

/// Create the elevated logon task directly (requires current process to be
/// elevated, or spawns an elevated `schtasks.exe` via UAC) and starts the task.
pub fn install_elevated_task_with_data_dir(agent_exe: &Path, data_dir: &Path) -> AppResult<String> {
    let task_run = format!("{} --data-dir {}", quote(agent_exe), quote(data_dir));
    if crate::windows::process_monitor::is_elevated() {
        let msg = run_schtasks(&[
            "/Create",
            "/TN",
            ELEVATED_TASK_NAME,
            "/TR",
            &task_run,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/F",
        ])
        .map_err(|e| {
            AppError::NotSupported(format!(
                "The elevated agent task could not be created: {e}"
            ))
        })?;
        // Disable AC-power-only restriction so laptops on battery also start elevated at logon.
        let _ = run_schtasks(&[
            "/Run",
            "/TN",
            ELEVATED_TASK_NAME,
        ]);
        return Ok(if msg.is_empty() {
            "Elevated agent task installed.".into()
        } else {
            msg
        });
    }

    let args = format!(
        "/Create /TN \"{ELEVATED_TASK_NAME}\" /TR \"\\\"{}\\\" --data-dir \\\"{}\\\"\" /SC ONLOGON /RL HIGHEST /F",
        agent_exe.to_string_lossy(),
        data_dir.to_string_lossy(),
    );
    match run_elevated_and_wait(Path::new("schtasks.exe"), &args, true) {
        Ok(0) => {
            let _ = start_elevated_task();
            Ok("Elevated agent task installed.".into())
        }
        Ok(code) => Err(AppError::NotSupported(format!(
            "Could not create elevated agent task (schtasks exited with code {code})."
        ))),
        Err(e) => Err(AppError::NotSupported(e)),
    }
}

pub fn elevated_task_installed() -> bool {
    run_schtasks(&["/Query", "/TN", ELEVATED_TASK_NAME]).is_ok()
}

pub fn start_elevated_task() -> AppResult<()> {
    run_schtasks(&["/Run", "/TN", ELEVATED_TASK_NAME])
        .map(|_| ())
        .map_err(|e| AppError::NotSupported(format!("Could not start the elevated agent task: {e}")))
}

pub fn remove_elevated_task() -> AppResult<()> {
    if crate::windows::process_monitor::is_elevated() {
        return match run_schtasks(&["/Delete", "/TN", ELEVATED_TASK_NAME, "/F"]) {
            Ok(_) => Ok(()),
            Err(e) => Err(AppError::NotSupported(format!(
                "Could not remove the elevated agent task: {e}"
            ))),
        };
    }

    let args = format!("/Delete /TN \"{ELEVATED_TASK_NAME}\" /F");
    match run_elevated_and_wait(Path::new("schtasks.exe"), &args, true) {
        Ok(0) => Ok(()),
        Ok(code) => Err(AppError::NotSupported(format!(
            "Could not remove the elevated agent task (schtasks exited with code {code})."
        ))),
        Err(e) => Err(AppError::NotSupported(e)),
    }
}

// ---------------------------------------------------------------------------
// Windows Guard Service (`NEXLOCKGuard`)
// ---------------------------------------------------------------------------

pub const GUARD_SERVICE_NAME: &str = "NEXLOCKGuard";

fn run_sc(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("sc.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Could not run sc.exe: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else if !stderr.is_empty() {
        Err(stderr)
    } else {
        Err(stdout)
    }
}

/// Returns `(installed, running)` for the `NEXLOCKGuard` Windows Service.
pub fn guard_service_status() -> (bool, bool) {
    match run_sc(&["query", GUARD_SERVICE_NAME]) {
        Ok(out) => {
            let running = out.to_ascii_uppercase().contains("RUNNING");
            (true, running)
        }
        Err(_) => (false, false),
    }
}

/// Returns human-readable `sc query` / error detail for diagnosing why the
/// `NEXLOCKGuard` Windows Service is stopped or unavailable.
pub fn guard_service_status_detail() -> (bool, bool, String) {
    match run_sc(&["query", GUARD_SERVICE_NAME]) {
        Ok(out) => {
            let upper = out.to_ascii_uppercase();
            let running = upper.contains("RUNNING");
            let state_line = out
                .lines()
                .find(|l| l.to_ascii_uppercase().contains("STATE"))
                .map(|l| l.trim().to_string())
                .unwrap_or_else(|| if running { "RUNNING".into() } else { "STOPPED".into() });
            let exit_line = out
                .lines()
                .find(|l| l.to_ascii_uppercase().contains("WIN32_EXIT_CODE"))
                .map(|l| l.trim().to_string());
            let detail = match exit_line {
                Some(ex) if !running => format!("{state_line} ({ex})"),
                _ => state_line,
            };
            (true, running, detail)
        }
        Err(err) => (false, false, err),
    }
}

/// Install (or update) and start the `NEXLOCKGuard` Windows Service. Requires
/// administrator privileges (called directly if elevated, or via UAC).
pub fn install_guard_service(service_exe: &Path) -> AppResult<String> {
    if !service_exe.is_file() {
        return Err(AppError::NotFound(format!(
            "Watchdog service executable not found at {}.",
            service_exe.display()
        )));
    }
    if !crate::windows::process_monitor::is_elevated() {
        return Err(AppError::NotSupported(
            "Administrator privileges are required to install the Windows Guard Service.".into(),
        ));
    }

    let bin_path = service_exe.to_string_lossy().to_string();
    let (already_installed, _) = guard_service_status();
    if already_installed {
        run_sc(&[
            "config",
            GUARD_SERVICE_NAME,
            "binPath=",
            &bin_path,
            "start=",
            "auto",
            "DisplayName=",
            "NEXLOCK Watchdog Service",
        ])
        .map_err(|e| AppError::NotSupported(format!("Could not update service: {e}")))?;
    } else {
        run_sc(&[
            "create",
            GUARD_SERVICE_NAME,
            "binPath=",
            &bin_path,
            "start=",
            "auto",
            "DisplayName=",
            "NEXLOCK Watchdog Service",
        ])
        .map_err(|e| AppError::NotSupported(format!("Could not create service: {e}")))?;
    }

    let _ = run_sc(&[
        "description",
        GUARD_SERVICE_NAME,
        "Monitors the NEXLOCK protection agent and automatically restarts it if stopped.",
    ]);
    let _ = run_sc(&[
        "failure",
        GUARD_SERVICE_NAME,
        "reset=",
        "0",
        "actions=",
        "restart/500/restart/500/restart/500",
    ]);
    let (_, is_running) = guard_service_status();
    if !is_running {
        run_sc(&["start", GUARD_SERVICE_NAME])
            .map_err(|e| AppError::NotSupported(format!("Service was installed but failed to start: {e}")))?;
    }
    Ok("Windows Guard Service installed and running.".into())
}

pub fn start_guard_service() -> AppResult<()> {
    let (installed, running) = guard_service_status();
    if !installed || running {
        return Ok(());
    }
    // Repair malformed ImagePath written by older builds (leading space before
    // quoted path causes SCM Error 87: "The parameter is incorrect.").
    if let Ok(qc) = run_sc(&["qc", GUARD_SERVICE_NAME]) {
        if let Some(line) = qc.lines().find(|l| l.to_ascii_uppercase().contains("BINARY_PATH_NAME")) {
            if let Some((_, raw_path)) = line.split_once(':') {
                let raw_no_first_space = raw_path.strip_prefix(' ').unwrap_or(raw_path);
                let cleaned = raw_no_first_space.trim().trim_matches('"');
                if (raw_no_first_space.starts_with(' ') || raw_no_first_space.starts_with('\t'))
                    && !cleaned.is_empty()
                {
                    let _ = run_sc(&["config", GUARD_SERVICE_NAME, "binPath=", cleaned]);
                }
            }
        }
    }
    run_sc(&["start", GUARD_SERVICE_NAME])
        .map(|_| ())
        .map_err(|e| AppError::NotSupported(format!("Could not start the guard service: {e}")))
}

pub fn stop_guard_service() -> AppResult<()> {
    let (installed, running) = guard_service_status();
    if !installed || !running {
        return Ok(());
    }
    let _ = run_sc(&["stop", GUARD_SERVICE_NAME]);
    for _ in 0..25 {
        let (_, still_running) = guard_service_status();
        if !still_running {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
    Ok(())
}

pub fn remove_guard_service() -> AppResult<()> {
    let (installed, _) = guard_service_status();
    if !installed {
        return Ok(());
    }
    stop_guard_service()?;
    run_sc(&["delete", GUARD_SERVICE_NAME])
        .map(|_| ())
        .map_err(|e| AppError::NotSupported(format!("Could not remove the guard service: {e}")))
}

// ---------------------------------------------------------------------------
// System info helpers
// ---------------------------------------------------------------------------

pub fn os_version_string() -> (String, String) {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product = registry::get_string(HKEY_LOCAL_MACHINE, key, "ProductName").unwrap_or_else(|| "Windows".into());
    let build = registry::get_string(HKEY_LOCAL_MACHINE, key, "CurrentBuildNumber").unwrap_or_default();
    let display = registry::get_string(HKEY_LOCAL_MACHINE, key, "DisplayVersion").unwrap_or_default();
    let ubr = registry::get_dword(HKEY_LOCAL_MACHINE, key, "UBR").unwrap_or(0);
    let version = match (display.is_empty(), build.is_empty()) {
        (false, false) => format!("{display} (build {build}.{ubr})"),
        (true, false) => format!("build {build}.{ubr}"),
        _ => String::new(),
    };
    (product, version)
}

pub fn webview2_version() -> Option<String> {
    let guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    let paths = [
        format!(r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}"),
        format!(r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"),
    ];
    for p in paths {
        if let Some(v) = registry::get_string(HKEY_LOCAL_MACHINE, &p, "pv") {
            return Some(v);
        }
        if let Some(v) = registry::get_string(HKEY_CURRENT_USER, &p, "pv") {
            return Some(v);
        }
    }
    None
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}
