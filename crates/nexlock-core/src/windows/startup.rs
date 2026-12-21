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

/// Register a logon task with highest privileges. Windows shows a UAC prompt;
/// if the user declines, an error is returned and nothing changes.
pub fn install_elevated_task(agent_exe: &Path) -> AppResult<String> {
    let task_run = quote(agent_exe);
    match run_schtasks(&[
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
    ]) {
        Ok(msg) => Ok(if msg.is_empty() { "Elevated agent task installed.".into() } else { msg }),
        Err(e) => Err(AppError::NotSupported(format!(
            "The elevated agent task could not be created (administrator approval is required): {e}"
        ))),
    }
}

pub fn elevated_task_installed() -> bool {
    run_schtasks(&["/Query", "/TN", ELEVATED_TASK_NAME]).is_ok()
}

pub fn remove_elevated_task() -> AppResult<()> {
    match run_schtasks(&["/Delete", "/TN", ELEVATED_TASK_NAME, "/F"]) {
        Ok(_) => Ok(()),
        Err(e) => Err(AppError::NotSupported(format!("Could not remove the elevated agent task: {e}"))),
    }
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
