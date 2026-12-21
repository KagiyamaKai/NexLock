//! Windows background watchdog service (`NEXLOCKGuard`).
//!
//! Runs in Session 0 under `LocalSystem` (installed explicitly with
//! administrator approval) and restarts `nexlock-agent.exe` into the active
//! interactive Windows session if the protection guard stops unexpectedly.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, SecurityImpersonation, TokenLinkedToken, TokenPrimary,
    TOKEN_ALL_ACCESS, TOKEN_LINKED_TOKEN,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows::Win32::UI::Shell::GetUserProfileDirectoryW;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

const SERVICE_NAME: &str = "NEXLOCKGuard";
const ELEVATED_TASK_NAME: &str = "NEXLOCK Agent (Elevated)";

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

fn encode_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn set_service_state(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32) {
    let raw = STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw as *mut c_void);
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    dwcontrol: u32,
    _dweventtype: u32,
    _lpeventdata: *mut c_void,
    _lpcontext: *mut c_void,
) -> u32 {
    match dwcontrol {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            set_service_state(SERVICE_STOP_PENDING, 3000);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name_w = encode_wide(SERVICE_NAME);
    let Ok(handle) = RegisterServiceCtrlHandlerExW(
        PCWSTR(name_w.as_ptr()),
        Some(service_ctrl_handler),
        None,
    ) else {
        return;
    };
    STATUS_HANDLE.store(handle.0 as usize, Ordering::SeqCst);
    set_service_state(SERVICE_START_PENDING, 2000);
    set_service_state(SERVICE_RUNNING, 0);

    watchdog_loop();

    set_service_state(SERVICE_STOPPED, 0);
}

fn session_process_presence(target_session: u32) -> (bool, bool) {
    let mut has_agent = false;
    let mut has_ui = false;
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return (false, false);
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let name = wide_to_string(&entry.szExeFile).to_ascii_lowercase();
                if name == "nexlock-agent.exe" || name == "nexlock.exe" {
                    let mut sess = u32::MAX;
                    if ProcessIdToSessionId(entry.th32ProcessID, &mut sess).is_ok()
                        && sess == target_session
                    {
                        if name == "nexlock-agent.exe" {
                            has_agent = true;
                        } else {
                            has_ui = true;
                        }
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    (has_agent, has_ui)
}

fn user_profile_dir(token: HANDLE) -> Option<PathBuf> {
    unsafe {
        let mut len = 512u32;
        let mut buf = vec![0u16; len as usize];
        if GetUserProfileDirectoryW(token, Some(PWSTR(buf.as_mut_ptr())), &mut len).is_err() {
            return None;
        }
        let s = wide_to_string(&buf);
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }
}

fn elevated_task_exists() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", ELEVATED_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn resolve_linked_token(user_token: HANDLE) -> Option<HANDLE> {
    unsafe {
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut ret = 0u32;
        if GetTokenInformation(
            user_token,
            TokenLinkedToken,
            Some(&mut linked as *mut TOKEN_LINKED_TOKEN as *mut c_void),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut ret,
        )
        .is_ok()
            && !linked.LinkedToken.is_invalid()
        {
            Some(linked.LinkedToken)
        } else {
            None
        }
    }
}

fn spawn_in_session(token: HANDLE, exe: &Path, args: Option<&str>) -> bool {
    if !exe.is_file() {
        return false;
    }
    unsafe {
        let mut primary = HANDLE::default();
        if DuplicateTokenEx(
            token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
        .is_err()
        {
            return false;
        }

        let mut env: *mut c_void = std::ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env, Some(primary), false).is_ok();

        let cmd_str = match args {
            Some(a) if !a.is_empty() => format!("\"{}\" {}", exe.to_string_lossy(), a),
            _ => format!("\"{}\"", exe.to_string_lossy()),
        };
        let mut cmd_w = encode_wide(&cmd_str);
        let dir_w = encode_wide(
            &exe.parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| ".".into()),
        );
        let mut desktop_w = encode_wide("winsta0\\default");

        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
            dwFlags: STARTF_USESHOWWINDOW,
            wShowWindow: SW_HIDE.0 as u16,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let flags = CREATE_NO_WINDOW
            | if has_env {
                CREATE_UNICODE_ENVIRONMENT
            } else {
                Default::default()
            };

        let ok = CreateProcessAsUserW(
            Some(primary),
            None,
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            flags,
            if has_env { Some(env) } else { None },
            PCWSTR(dir_w.as_ptr()),
            &si,
            &mut pi,
        )
        .is_ok();

        if ok {
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
        }
        if has_env && !env.is_null() {
            let _ = DestroyEnvironmentBlock(env);
        }
        let _ = CloseHandle(primary);
        ok
    }
}

fn watchdog_loop() {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let agent_exe = exe_dir.join("nexlock-agent.exe");
    let ui_exe = exe_dir.join("NEXLOCK.exe");
    let mut last_spawn: Option<Instant> = None;

    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            break;
        }
        if !agent_exe.is_file() {
            continue;
        }

        let session_id = unsafe { WTSGetActiveConsoleSessionId() };
        if session_id == u32::MAX || session_id == 0 {
            continue;
        }

        let (has_agent, has_ui) = session_process_presence(session_id);
        if has_agent {
            continue;
        }

        if let Some(prev) = last_spawn {
            if prev.elapsed() < Duration::from_secs(2) {
                continue;
            }
        }

        let mut user_token = HANDLE::default();
        if unsafe { WTSQueryUserToken(session_id, &mut user_token) }.is_err() {
            continue;
        }

        let Some(profile) = user_profile_dir(user_token) else {
            unsafe {
                let _ = CloseHandle(user_token);
            }
            continue;
        };
        let data_dir = profile.join("AppData").join("Local").join("NEXLOCK");
        if !data_dir.join("nexlock.db").is_file() {
            unsafe {
                let _ = CloseHandle(user_token);
            }
            continue;
        }

        last_spawn = Some(Instant::now());
        let data_arg = format!("--data-dir \"{}\"", data_dir.to_string_lossy());

        let linked = if elevated_task_exists() {
            resolve_linked_token(user_token)
        } else {
            None
        };
        let agent_token = linked.unwrap_or(user_token);
        let launched = spawn_in_session(agent_token, &agent_exe, Some(&data_arg));
        if let Some(l) = linked {
            unsafe {
                let _ = CloseHandle(l);
            }
        }

        if launched && !has_ui && ui_exe.is_file() {
            std::thread::sleep(Duration::from_millis(250));
            let _ = spawn_in_session(user_token, &ui_exe, Some("--minimized"));
        }

        unsafe {
            let _ = CloseHandle(user_token);
        }
    }
}

fn main() {
    let mut name_w = encode_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe {
        let _ = StartServiceCtrlDispatcherW(table.as_ptr());
    }
}
