use std::ffi::c_void;

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Lower-case executable file name, e.g. `chrome.exe`.
    pub name: String,
    /// Full image path when it can be read (may be `None` for protected processes).
    pub path: Option<String>,
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Normalize a Windows path for comparison (strip `\\?\` prefix, lower-case, forward slashes).
pub fn normalize_path(path: &str) -> String {
    let p = path.trim().trim_matches('"');
    let p = p.strip_prefix(r"\\?\").unwrap_or(p);
    p.replace('/', "\\").to_lowercase()
}

/// Canonicalize a path on disk (falls back to the normalized input when the
/// file does not exist).
pub fn canonical_path(path: &str) -> String {
    let raw = path.trim().trim_matches('"');
    match std::fs::canonicalize(raw) {
        Ok(p) => {
            let s = p.to_string_lossy().to_string();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        }
        Err(_) => raw.to_string(),
    }
}

/// Full image path of a process, if accessible.
pub fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(handle);
        if ok && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

/// Snapshot all running processes via Toolhelp32.
pub fn snapshot_processes() -> Vec<ProcessInfo> {
    let mut out = Vec::new();
    unsafe {
        let snapshot: HANDLE = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) => h,
            Err(_) => return out,
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 {
                    let name = wide_to_string(&entry.szExeFile).to_lowercase();
                    out.push(ProcessInfo {
                        pid,
                        name,
                        path: None,
                    });
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

/// Fill `path` for a snapshot entry on demand (expensive; call only for name matches).
pub fn resolve_path(info: &mut ProcessInfo) {
    if info.path.is_none() {
        info.path = process_image_path(info.pid);
    }
}

/// Terminate a single PID. Callers MUST verify the image path before calling.
pub fn terminate_pid(pid: u32) -> bool {
    unsafe {
        match OpenProcess(PROCESS_TERMINATE, false, pid) {
            Ok(handle) => {
                let ok = TerminateProcess(handle, 1).is_ok();
                let _ = CloseHandle(handle);
                ok
            }
            Err(_) => false,
        }
    }
}

/// True if any process with this lower-case executable name is running.
pub fn is_process_running(exe_name: &str) -> bool {
    let target = exe_name.to_lowercase();
    snapshot_processes().iter().any(|p| p.name == target)
}

/// True if any running process has this normalized full image path.
pub fn is_path_running(normalized_path: &str) -> bool {
    let target = normalize_path(normalized_path);
    for mut p in snapshot_processes() {
        if p.name != exe_file_name(&target) {
            continue;
        }
        if let Some(path) = process_image_path(p.pid) {
            if normalize_path(&path) == target {
                p.path = Some(path);
                return true;
            }
        }
    }
    false
}

pub fn exe_file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

/// Seconds since the last keyboard/mouse input on this session.
pub fn system_idle_seconds() -> u64 {
    unsafe {
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut lii).as_bool() {
            let now = GetTickCount();
            let elapsed_ms = now.wrapping_sub(lii.dwTime);
            (elapsed_ms / 1000) as u64
        } else {
            0
        }
    }
}

/// True when the current process token is elevated.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// True when a process with `pid` currently exists and has not exited yet.
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code).is_ok();
        let _ = CloseHandle(handle);
        const STILL_ACTIVE: u32 = 259;
        ok && code == STILL_ACTIVE
    }
}

/// Spawn an executable detached (and outside the caller's Job object when
/// Windows permits `CREATE_BREAKAWAY_FROM_JOB`) with no console window.
pub fn spawn_detached_breakaway(
    exe_path: &std::path::Path,
    args: &[&str],
    data_dir_override: Option<&std::path::Path>,
) -> std::io::Result<u32> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    let build = |flags: u32| {
        let mut cmd = Command::new(exe_path);
        cmd.args(args).creation_flags(flags);
        if let Some(parent) = exe_path.parent() {
            cmd.current_dir(parent);
        }
        if let Some(dir) = data_dir_override {
            cmd.env("NEXLOCK_DATA_DIR", dir);
        }
        cmd
    };

    match build(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB).spawn() {
        Ok(child) => Ok(child.id()),
        Err(_) => {
            let child = build(DETACHED_PROCESS | CREATE_NO_WINDOW).spawn()?;
            Ok(child.id())
        }
    }
}

/// Spawn an executable with its own directory as the working directory.
pub fn spawn_executable(exe_path: &str) -> std::io::Result<u32> {
    use std::process::Command;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let path = std::path::Path::new(exe_path);
    let mut cmd = Command::new(path);
    if let Some(parent) = path.parent() {
        cmd.current_dir(parent);
    }
    // Detach so the protected app does not die with the agent's console handles.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(DETACHED_PROCESS);
    }
    let child = cmd.spawn()?;
    Ok(child.id())
}
