//! Installed-application discovery: Start Menu / Desktop shortcuts (`.lnk`),
//! plus registry uninstall entries. Read-only; never launches anything.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use windows::core::{Interface, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

use crate::database::models::DiscoveredApp;
use crate::windows::file_info;
use crate::windows::process_monitor::normalize_path;
use crate::windows::registry;

struct ComGuard;
impl ComGuard {
    fn new() -> Self {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        }
        ComGuard
    }
}
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Resolve a `.lnk` shortcut to its target path via IShellLinkW.
fn resolve_lnk(lnk_path: &Path) -> Option<PathBuf> {
    unsafe {
        let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let persist = shell_link.cast::<windows::Win32::System::Com::IPersistFile>().ok()?;
        let wide_path = wide(&lnk_path.to_string_lossy());
        persist.Load(PCWSTR(wide_path.as_ptr()), windows::Win32::System::Com::STGM_READ).ok()?;
        let mut buf = [0u16; 1024];
        shell_link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        if end == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
    }
}

fn collect_lnk_files(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if depth > 6 || out.len() > 2000 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            collect_lnk_files(&path, depth + 1, out);
        } else if ft.is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if ext == "lnk" {
                out.push(path);
            }
        }
    }
}

fn expand_env(input: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = chars[i + 1..].iter().position(|c| *c == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if let Ok(val) = std::env::var(&name) {
                    out.push_str(&val);
                    i = i + end + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Guess a category from the application name / publisher.
pub fn guess_category(name: &str, publisher: Option<&str>) -> String {
    let hay = format!("{} {}", name, publisher.unwrap_or("")).to_lowercase();
    let rules: [(&str, &[&str]); 6] = [
        ("Browsers", &["chrome", "firefox", "edge", "brave", "opera", "vivaldi", "browser", "waterfox", "librewolf"]),
        ("Communication", &["discord", "slack", "teams", "zoom", "telegram", "whatsapp", "skype", "signal", "thunderbird", "outlook", "mail"]),
        ("Games", &["steam", "epic games", "riot", "battle.net", "gog", "minecraft", "roblox", "ea app", "ubisoft", "game"]),
        ("Development", &["visual studio", "vs code", "vscode", "cursor", "pycharm", "intellij", "idea", "webstorm", "postman", "docker", "github", "git ", "sublime", "android studio", "rustrover", "jetbrains", "terminal", "powershell"]),
        ("Productivity", &["word", "excel", "powerpoint", "onenote", "office", "libreoffice", "obsidian", "notion", "evernote", "todoist", "acrobat", "todo", "notes"]),
        ("Utilities", &["7-zip", "winrar", "vlc", "calculator", "paint", "photos", "snipping", "notepad", "everything", "sharex", "bitwarden", "keepass", "ccleaner", "task manager", "file explorer", "media player", "recorder", "putty", "wireshark"]),
    ];
    for (category, keywords) in rules {
        if keywords.iter().any(|k| hay.contains(k)) {
            return category.to_string();
        }
    }
    "Custom".to_string()
}

fn is_excluded_exe(name_lower: &str, full_lower: &str) -> bool {
    if name_lower == "nexlock.exe" || name_lower == "nexlock-agent.exe" {
        return true;
    }
    if full_lower.contains(r"\nexlock\target\") || full_lower.contains(r"\nexlock\src-tauri\") {
        return true;
    }
    if full_lower.contains(r"\windows\") || full_lower.contains(r"\windowsapps\") {
        return true;
    }
    const BAD_PREFIXES: &[&str] = &[
        "unins", "uninst", "vcredist", "vc_redist", "dotnet", "dxsetup", "setup", "update", "updater", "crash",
        "crashpad", "reporter", "repair", "install", "installer", "msiexec", "helper", "elevate", "launcher_",
    ];
    if BAD_PREFIXES.iter().any(|p| name_lower.starts_with(p)) {
        return true;
    }
    if name_lower.ends_with("update.exe") || name_lower.ends_with("updater.exe") || name_lower.ends_with("helper.exe") {
        return true;
    }
    false
}

fn normalize_for_match(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase()
}

fn make_entry(exe: &Path, name_hint: Option<&str>, publisher_hint: Option<&str>) -> Option<DiscoveredApp> {
    let exe_str = exe.to_string_lossy().to_string();
    let exe_lower = exe_str.to_lowercase();
    let file_name = exe.file_name()?.to_string_lossy().to_lowercase();
    if !file_name.ends_with(".exe") || is_excluded_exe(&file_name, &exe_lower) {
        return None;
    }
    let meta = std::fs::metadata(exe).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let publisher = file_info::publisher(&exe_str).or_else(|| publisher_hint.map(|s| s.to_string()));
    let name = name_hint
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| file_info::file_description(&exe_str))
        .or_else(|| file_info::product_name(&exe_str))
        .unwrap_or_else(|| {
            exe.file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| file_name.clone())
        });
    let category = guess_category(&name, publisher.as_deref());
    Some(DiscoveredApp {
        name,
        exe_path: exe_str,
        exe_name: file_name,
        publisher,
        category,
        icon_path: None,
        source: "discovered".into(),
    })
}

fn pick_exe_from_dir(dir: &Path, display_name: &str) -> Option<PathBuf> {
    if dir.is_file() {
        return Some(dir.to_path_buf());
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let target = normalize_for_match(display_name);
    let mut best: Option<(i32, PathBuf)> = None;
    let mut single: Option<PathBuf> = None;
    let mut candidate_count = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().map(|s| s.to_string_lossy().to_lowercase()) else { continue };
        if !file_name.ends_with(".exe") || is_excluded_exe(&file_name, &file_name) {
            continue;
        }
        candidate_count += 1;
        let stem = normalize_for_match(path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default().as_str());
        let mut score = 0;
        if !target.is_empty() && !stem.is_empty() && (target.contains(&stem) || stem.contains(&target)) {
            score += 50 + stem.len() as i32;
        }
        if file_name == "app.exe" || file_name == "application.exe" {
            score += 5;
        }
        if score > 0 {
            if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best = Some((score, path.clone()));
            }
        }
        if single.is_none() {
            single = Some(path);
        } else {
            single = None;
        }
    }
    if let Some((_, p)) = best {
        return Some(p);
    }
    if candidate_count == 1 {
        single
    } else {
        None
    }
}

fn scan_registry(out: &mut Vec<DiscoveredApp>, seen: &mut HashSet<String>) {
    let roots = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];
    for (root, base) in roots {
        for sub in registry::enum_subkeys(root, base) {
            let full = format!("{base}\\{sub}");
            let Some(hkey) = registry::open_read(root, &full) else { continue };
            // Read values through RegQueryValueExW on the open key.
            let display_name = query_key_string(hkey, "DisplayName");
            let display_icon = query_key_string(hkey, "DisplayIcon");
            let install_location = query_key_string(hkey, "InstallLocation");
            let publisher = query_key_string(hkey, "Publisher");
            let system_component = query_key_dword(hkey, "SystemComponent").unwrap_or(0);
            registry::close(hkey);

            if system_component == 1 {
                continue;
            }
            let Some(name) = display_name else { continue };
            if name.trim().is_empty() {
                continue;
            }
            let mut exe: Option<PathBuf> = None;
            if let Some(icon) = display_icon {
                let cleaned = parse_display_icon(&icon);
                if let Some(p) = cleaned {
                    if p.to_lowercase().ends_with(".exe") && p.contains('\\') && Path::new(&p).is_file() {
                        exe = Some(PathBuf::from(p));
                    }
                }
            }
            if exe.is_none() {
                if let Some(loc) = install_location {
                    let loc_path = PathBuf::from(loc.trim().trim_matches('"'));
                    if loc_path.exists() {
                        exe = pick_exe_from_dir(&loc_path, &name);
                    }
                }
            }
            let Some(exe) = exe else { continue };
            let key = normalize_path(&exe.to_string_lossy());
            if seen.contains(&key) {
                continue;
            }
            if let Some(entry) = make_entry(&exe, Some(&name), publisher.as_deref()) {
                seen.insert(key);
                out.push(entry);
            }
        }
    }
}

fn parse_display_icon(raw: &str) -> Option<String> {
    let expanded = expand_env(raw.trim());
    let s = expanded.trim().trim_matches('"');
    // Strip trailing icon index like ",0" or ",-101".
    let mut candidate = s.to_string();
    if let Some(idx) = s.rfind(',') {
        let suffix = s[idx + 1..].trim();
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit() || c == '-') {
            candidate = s[..idx].trim().trim_matches('"').to_string();
        }
    }
    let candidate = expand_env(&candidate);
    if candidate.is_empty() {
        None
    } else {
        Some(candidate)
    }
}

fn query_key_string(hkey: windows::Win32::System::Registry::HKEY, name: &str) -> Option<String> {
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_SZ};
    unsafe {
        let wide_name = wide(name);
        let mut ty = windows::Win32::System::Registry::REG_VALUE_TYPE::default();
        let mut size = 0u32;
        let err = RegQueryValueExW(hkey, PCWSTR(wide_name.as_ptr()), None, Some(&mut ty), None, Some(&mut size));
        if err.0 != 0 || size == 0 || size > 65536 {
            return None;
        }
        if ty != REG_SZ && ty != windows::Win32::System::Registry::REG_EXPAND_SZ {
            return None;
        }
        let mut buf = vec![0u16; (size as usize / 2) + 2];
        let mut size2 = (buf.len() * 2) as u32;
        let err = RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut size2),
        );
        if err.0 != 0 {
            return None;
        }
        let chars = ((size2 as usize) / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..chars]).trim_end_matches('\0').trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

fn query_key_dword(hkey: windows::Win32::System::Registry::HKEY, name: &str) -> Option<u32> {
    use windows::Win32::System::Registry::RegQueryValueExW;
    unsafe {
        let wide_name = wide(name);
        let mut ty = windows::Win32::System::Registry::REG_VALUE_TYPE::default();
        let mut data = 0u32;
        let mut size = 4u32;
        let err = RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut ty),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut size),
        );
        if err.0 == 0 && size == 4 {
            Some(data)
        } else {
            None
        }
    }
}

/// Discover installed applications from Start Menu / Desktop shortcuts and
/// registry uninstall entries. Duplicates and NEXLOCK itself are excluded.
pub fn discover_installed_apps() -> Vec<DiscoveredApp> {
    let _com = ComGuard::new();
    let mut out: Vec<DiscoveredApp> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. Shortcuts (Start Menu + Desktop, all users + current user).
    let mut lnk_files = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(pd) = std::env::var("ProgramData") {
        dirs.push(PathBuf::from(&pd).join(r"Microsoft\Windows\Start Menu\Programs"));
        dirs.push(PathBuf::from(&pd).join("Desktop"));
    }
    if let Ok(ad) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(&ad).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        dirs.push(PathBuf::from(&up).join("Desktop"));
    }
    if let Ok(public) = std::env::var("PUBLIC") {
        dirs.push(PathBuf::from(public).join("Desktop"));
    }
    for d in &dirs {
        collect_lnk_files(d, 0, &mut lnk_files);
    }
    for lnk in lnk_files {
        let Some(target) = resolve_lnk(&lnk) else { continue };
        let Some(entry) = make_entry(&target, None, None) else { continue };
        let key = normalize_path(&entry.exe_path);
        if seen.insert(key) {
            out.push(entry);
        }
    }

    // 2. Registry uninstall entries.
    scan_registry(&mut out, &mut seen);

    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out.truncate(500);
    out
}
