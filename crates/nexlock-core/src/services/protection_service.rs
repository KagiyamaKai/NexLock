//! Application protection configuration: protected apps, per-profile rules,
//! profiles (Default / Work / Guest / custom), pause/resume and Lock All.
//! This module only manages configuration and events; process enforcement is
//! performed by `nexlock-agent.exe`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::database::models::*;
use crate::database::repositories as repo;
use crate::errors::{AppError, AppResult};
use crate::security::encryption::sha256_hex;
use crate::services::authentication_service;
use crate::services::notification_service::{self, NotifyCategory};
use crate::windows::{discovery, file_info, icons, process_monitor};
use crate::Core;

fn icons_dir(core: &Core) -> PathBuf {
    core.data_dir.join("icons")
}

fn is_nexlock_binary(exe_name: &str, exe_path: &str) -> bool {
    let lower = exe_path.to_lowercase();
    exe_name == "nexlock.exe"
        || exe_name == "nexlock-agent.exe"
        || lower.contains(r"\nexlock\target\")
        || lower.contains(r"\nexlock\src-tauri\")
}

/// Extract (or reuse) a PNG icon for an executable.
pub fn ensure_icon(core: &Core, exe_path: &str) -> Option<String> {
    let key = sha256_hex(process_monitor::normalize_path(exe_path).as_bytes());
    let dest = icons_dir(core).join(format!("{}.png", &key[..24]));
    if dest.is_file() {
        return Some(dest.to_string_lossy().to_string());
    }
    icons::extract_icon_png(exe_path, &dest)
}

/// Which of the given executable paths currently have a running process.
fn running_set(paths: &[String]) -> HashSet<String> {
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for p in paths {
        let norm = process_monitor::normalize_path(p);
        by_name
            .entry(process_monitor::exe_file_name(&norm))
            .or_default()
            .push(norm);
    }
    let mut running = HashSet::new();
    if by_name.is_empty() {
        return running;
    }
    for proc_info in process_monitor::snapshot_processes() {
        let Some(candidates) = by_name.get(&proc_info.name) else { continue };
        if let Some(path) = process_monitor::process_image_path(proc_info.pid) {
            let norm = process_monitor::normalize_path(&path);
            if candidates.iter().any(|c| c == &norm) {
                running.insert(norm);
            }
        }
    }
    running
}

fn attach_running(apps: &mut [ProtectedApp]) {
    let paths: Vec<String> = apps.iter().map(|a| a.exe_path.clone()).collect();
    let running = running_set(&paths);
    for app in apps.iter_mut() {
        app.running = running.contains(&process_monitor::normalize_path(&app.exe_path));
    }
}

// ---------------------------------------------------------------------------
// Protected applications
// ---------------------------------------------------------------------------

pub fn list_apps(core: &Core, profile_id: Option<i64>) -> AppResult<Vec<ProtectedApp>> {
    let conn = core.db.lock();
    let pid = match profile_id {
        Some(id) => id,
        None => repo::get_active_profile_id(&conn)?,
    };
    let mut apps = repo::list_protected_apps(&conn, pid)?;
    drop(conn);
    attach_running(&mut apps);
    Ok(apps)
}

pub fn get_app(core: &Core, app_id: i64) -> AppResult<ProtectedApp> {
    let conn = core.db.lock();
    let pid = repo::get_active_profile_id(&conn)?;
    let mut app = repo::get_protected_app(&conn, app_id, pid)?
        .ok_or_else(|| AppError::NotFound("Protected application not found.".into()))?;
    drop(conn);
    attach_running(std::slice::from_mut(&mut app));
    Ok(app)
}

/// Scan installed applications and cache their icons. Read-only: nothing is
/// protected until the user selects entries.
pub fn scan_installed(core: &Core) -> AppResult<Vec<DiscoveredApp>> {
    let mut apps = discovery::discover_installed_apps();
    for app in apps.iter_mut() {
        if is_nexlock_binary(&app.exe_name, &app.exe_path) {
            continue;
        }
        app.icon_path = ensure_icon(core, &app.exe_path);
    }
    apps.retain(|a| !is_nexlock_binary(&a.exe_name, &a.exe_path));
    Ok(apps)
}

pub fn add_app(core: &Core, user_id: i64, input: &AddAppInput) -> AppResult<ProtectedApp> {
    let raw = input.exe_path.trim().trim_matches('"');
    if raw.is_empty() {
        return Err(AppError::Validation("Choose an executable to protect.".into()));
    }
    let canonical = process_monitor::canonical_path(raw);
    let path = PathBuf::from(&canonical);
    let meta = std::fs::metadata(&path)
        .map_err(|_| AppError::Validation("That executable could not be found.".into()))?;
    if !meta.is_file() {
        return Err(AppError::Validation("That path is not a file.".into()));
    }
    let exe_name = process_monitor::exe_file_name(&canonical);
    if !exe_name.ends_with(".exe") {
        return Err(AppError::Validation("Only .exe applications can be protected.".into()));
    }
    if is_nexlock_binary(&exe_name, &canonical) {
        return Err(AppError::Validation("NEXLOCK cannot protect itself.".into()));
    }
    {
        let conn = core.db.lock();
        if repo::find_app_by_path(&conn, &canonical)?.is_some() {
            return Err(AppError::Validation("That application is already protected.".into()));
        }
    }

    let publisher = input
        .publisher
        .clone()
        .filter(|p| !p.trim().is_empty())
        .or_else(|| file_info::publisher(&canonical));
    let name = input
        .name
        .clone()
        .map(|n| n.trim().chars().take(80).collect::<String>())
        .filter(|n| !n.is_empty())
        .or_else(|| file_info::file_description(&canonical))
        .or_else(|| file_info::product_name(&canonical))
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| exe_name.clone())
        });
    let category = match input.category.as_deref() {
        Some(c) if !c.trim().is_empty() => normalize_category(c),
        _ => discovery::guess_category(&name, publisher.as_deref()),
    };
    let icon_path = ensure_icon(core, &canonical);
    let sha = file_info::sha256_file(&canonical);
    let source = match input.source.as_deref() {
        Some("discovered") => "discovered",
        _ => "manual",
    };

    let new_app = repo::NewProtectedApp {
        name: name.clone(),
        exe_path: canonical.clone(),
        exe_name: exe_name.clone(),
        publisher: publisher.clone(),
        category: category.clone(),
        icon_path: icon_path.clone(),
        source: source.to_string(),
        exe_sha256: sha,
    };

    let app_id = {
        let mut conn = core.db.lock();
        let pid = repo::get_active_profile_id(&conn)?;
        let tx = conn.transaction()?;
        let id = repo::insert_protected_app(&tx, &new_app)?;
        repo::ensure_rule(&tx, id, pid)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "app_protected",
                severity: "info",
                description: &format!("Application added to protection: {name}."),
                app_id: Some(id),
                metadata: Some(&format!(
                    "{{\"exe\":\"{}\"}}",
                    exe_name.replace('"', "")
                )),
            },
        )?;
        tx.commit()?;
        id
    };
    get_app(core, app_id)
}

/// Add several applications (used after "Scan installed apps"). Already
/// protected apps are skipped silently; other errors are reported per entry.
pub fn add_discovered_apps(core: &Core, user_id: i64, inputs: &[AddAppInput]) -> AppResult<Vec<ProtectedApp>> {
    let mut added = Vec::new();
    for input in inputs.iter().take(200) {
        match add_app(core, user_id, input) {
            Ok(app) => added.push(app),
            Err(AppError::Validation(msg)) if msg.contains("already protected") => {}
            Err(e) => return Err(e),
        }
    }
    Ok(added)
}

/// Remove an app from protection. Requires primary auth (+ TOTP when MFA).
pub fn remove_app(core: &Core, user_id: i64, app_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    let app = get_app(core, app_id)?;
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let removed = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let removed = repo::delete_protected_app(&tx, app_id)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "app_unprotected",
                severity: "warning",
                description: &format!("Application removed from protection: {}.", app.name),
                app_id: None,
                metadata: Some(&format!("{{\"exe\":\"{}\"}}", app.exe_name.replace('"', ""))),
            },
        )?;
        tx.commit()?;
        removed
    };
    if removed.is_some() {
        if let Some(icon) = app.icon_path {
            let path = PathBuf::from(&icon);
            if path.starts_with(icons_dir(core)) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    Ok(())
}

/// Enable or disable protection for an app. Disabling requires re-auth.
pub fn set_app_enabled(
    core: &Core,
    user_id: i64,
    app_id: i64,
    enabled: bool,
    reauth: Option<&ReauthInput>,
) -> AppResult<ProtectedApp> {
    let app = get_app(core, app_id)?;
    if !enabled {
        let reauth = reauth.ok_or_else(|| {
            AppError::Unauthorized("Confirm your identity to disable protection for this application.".into())
        })?;
        authentication_service::verify_reauth(core, user_id, reauth, true)?;
    }
    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::set_app_enabled(&tx, app_id, enabled)?;
        let description = if enabled {
            format!("Protection enabled for {}.", app.name)
        } else {
            format!("Protection disabled for {}.", app.name)
        };
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: if enabled { "app_protected" } else { "app_unprotected" },
                severity: if enabled { "info" } else { "warning" },
                description: &description,
                app_id: Some(app_id),
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    get_app(core, app_id)
}

/// Rename / recategorize an app (metadata only, no re-auth required).
pub fn update_app(
    core: &Core,
    user_id: i64,
    app_id: i64,
    name: &str,
    category: &str,
    icon_path: Option<&str>,
) -> AppResult<ProtectedApp> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(AppError::Validation("Application name must be between 1 and 80 characters.".into()));
    }
    let category = normalize_category(category);
    let app = get_app(core, app_id)?;
    let conn = core.db.lock();
    repo::update_app_metadata(&conn, app_id, name, &category, icon_path)?;
    let _ = user_id;
    let pid = repo::get_active_profile_id(&conn)?;
    let updated = repo::get_protected_app(&conn, app_id, pid)?
        .ok_or_else(|| AppError::NotFound("Protected application not found.".into()))?;
    drop(conn);
    let _ = app;
    Ok(updated)
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

fn validate_minutes(label: &str, value: Option<i64>) -> AppResult<()> {
    if let Some(m) = value {
        if !(1..=1440).contains(&m) {
            return Err(AppError::Validation(format!("{label} must be between 1 and 1440 minutes.")));
        }
    }
    Ok(())
}

fn validate_time(hhmm: &str) -> bool {
    let mut parts = hhmm.split(':');
    let (Some(h), Some(m), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    match (h.parse::<u32>(), m.parse::<u32>()) {
        (Ok(h), Ok(m)) => h < 24 && m < 60,
        _ => false,
    }
}

/// Validate the schedule JSON: `{ "days": [0..6], "windows": [["HH:MM","HH:MM"]] }`.
pub fn validate_schedule(raw: &str) -> AppResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|_| AppError::Validation("Schedule must be valid JSON.".into()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| AppError::Validation("Schedule must be a JSON object.".into()))?;
    if let Some(days) = obj.get("days") {
        let arr = days
            .as_array()
            .ok_or_else(|| AppError::Validation("Schedule 'days' must be an array of numbers 0-6.".into()))?;
        for d in arr {
            match d.as_i64() {
                Some(n) if (0..=6).contains(&n) => {}
                _ => return Err(AppError::Validation("Schedule 'days' must contain numbers from 0 (Sunday) to 6 (Saturday).".into())),
            }
        }
    }
    if let Some(windows) = obj.get("windows") {
        let arr = windows
            .as_array()
            .ok_or_else(|| AppError::Validation("Schedule 'windows' must be an array of [\"HH:MM\",\"HH:MM\"] pairs.".into()))?;
        for w in arr {
            let pair = w
                .as_array()
                .filter(|p| p.len() == 2)
                .ok_or_else(|| AppError::Validation("Each schedule window must be [\"HH:MM\",\"HH:MM\"].".into()))?;
            let start = pair[0].as_str().unwrap_or("");
            let end = pair[1].as_str().unwrap_or("");
            if !validate_time(start) || !validate_time(end) {
                return Err(AppError::Validation("Schedule window times must use 24-hour HH:MM format.".into()));
            }
        }
    }
    Ok(())
}

fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    if h < 24 && m < 60 {
        Some(h * 60 + m)
    } else {
        None
    }
}

/// Evaluate whether a rule's JSON schedule (`{ "days": [0..6], "windows": [["HH:MM","HH:MM"]] }`)
/// is active at `now` (local wall-clock time; `0 = Sunday .. 6 = Saturday`).
/// Empty/missing schedules return `true` (always active). Unparseable JSON fails secure (`true`).
pub fn schedule_active_at(schedule: Option<&str>, now: chrono::DateTime<chrono::Local>) -> bool {
    use chrono::Timelike;
    let Some(raw) = schedule.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return true;
    };
    let Some(obj) = value.as_object() else {
        return true;
    };

    let day_now = now.date_naive();
    let weekday = chrono::Datelike::weekday(&day_now).num_days_from_sunday() as i64;
    let prev_weekday = (weekday + 6) % 7;
    let mins = now.hour() * 60 + now.minute();

    let allowed_days: Option<Vec<i64>> = obj.get("days").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|x| x.as_i64())
            .filter(|n| (0..=6).contains(n))
            .collect()
    });
    let day_allowed = |d: i64| match &allowed_days {
        Some(list) if !list.is_empty() => list.contains(&d),
        _ => true,
    };

    let windows: Vec<(u32, u32)> = obj
        .get("windows")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|w| {
                    let pair = w.as_array().filter(|p| p.len() == 2)?;
                    Some((parse_hhmm(pair[0].as_str()?)?, parse_hhmm(pair[1].as_str()?)?))
                })
                .collect()
        })
        .unwrap_or_default();

    if windows.is_empty() {
        return day_allowed(weekday);
    }

    for (start, end) in windows {
        if start == end {
            // Equal start/end means the whole 24-hour day.
            if day_allowed(weekday) {
                return true;
            }
        } else if start < end {
            if day_allowed(weekday) && mins >= start && mins < end {
                return true;
            }
        } else {
            // Overnight window (e.g. 22:00 -> 06:00): after `start` belongs to
            // today's weekday; before `end` belongs to yesterday's weekday.
            if (mins >= start && day_allowed(weekday)) || (mins < end && day_allowed(prev_weekday)) {
                return true;
            }
        }
    }
    false
}

/// Evaluate whether a rule's JSON schedule is active right now (local time).
pub fn schedule_active(schedule: Option<&str>) -> bool {
    schedule_active_at(schedule, chrono::Local::now())
}

#[cfg(test)]
mod schedule_tests {
    use super::*;
    use chrono::TimeZone;

    fn local(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> chrono::DateTime<chrono::Local> {
        chrono::Local.with_ymd_and_hms(y, mo, d, h, mi, 0).single().unwrap()
    }

    #[test]
    fn schedule_evaluation_covers_days_windows_and_overnight() {
        // None / empty / invalid -> fail-secure (always active).
        let mon_10 = local(2026, 12, 21, 10, 0); // Monday = 1
        assert!(schedule_active_at(None, mon_10));
        assert!(schedule_active_at(Some(""), mon_10));
        assert!(schedule_active_at(Some("{bad"), mon_10));

        let work = r#"{"days":[1,2,3,4,5],"windows":[["09:00","17:00"]]}"#;
        assert!(schedule_active_at(Some(work), local(2026, 12, 21, 9, 0)));
        assert!(schedule_active_at(Some(work), local(2026, 12, 21, 16, 59)));
        assert!(!schedule_active_at(Some(work), local(2026, 12, 21, 17, 0)));
        assert!(!schedule_active_at(Some(work), local(2026, 12, 21, 8, 59)));
        assert!(!schedule_active_at(Some(work), local(2026, 12, 20, 10, 0))); // Sunday = 0

        // Overnight window: Mon 22:00 -> Tue 06:00
        let night = r#"{"days":[1],"windows":[["22:00","06:00"]]}"#;
        assert!(schedule_active_at(Some(night), local(2026, 12, 21, 23, 0))); // Mon night
        assert!(schedule_active_at(Some(night), local(2026, 12, 22, 5, 30))); // Tue early AM
        assert!(!schedule_active_at(Some(night), local(2026, 12, 22, 6, 0))); // Tue 06:00 ended
        assert!(!schedule_active_at(Some(night), local(2026, 12, 22, 23, 0))); // Tue night not in days

        // Days only (no windows)
        let days_only = r#"{"days":[0,6]}"#;
        assert!(schedule_active_at(Some(days_only), local(2026, 12, 20, 12, 0)));
        assert!(!schedule_active_at(Some(days_only), local(2026, 12, 21, 12, 0)));
    }
}

pub fn get_app_rule(core: &Core, app_id: i64, profile_id: Option<i64>) -> AppResult<AppRule> {
    let conn = core.db.lock();
    let pid = match profile_id {
        Some(id) => id,
        None => repo::get_active_profile_id(&conn)?,
    };
    if repo::get_protected_app(&conn, app_id, pid)?.is_none() {
        return Err(AppError::NotFound("Protected application not found.".into()));
    }
    Ok(repo::get_rule(&conn, app_id, pid)?.unwrap_or_else(|| AppRule::default_for(app_id, pid)))
}

/// Save protection rules for an app in a profile. Requires re-auth (+ TOTP when
/// MFA is enabled) because rules change how protection behaves.
pub fn save_rule(
    core: &Core,
    user_id: i64,
    app_id: i64,
    profile_id: i64,
    input: &RuleInput,
    reauth: &ReauthInput,
) -> AppResult<AppRule> {
    validate_minutes("Lock after inactivity", input.lock_after_inactivity_minutes)?;
    validate_minutes("Lock after timeout", input.lock_after_timeout_minutes)?;
    if let Some(schedule) = &input.schedule {
        validate_schedule(schedule)?;
    }
    if let Some(custom) = &input.custom_rules {
        if custom.chars().count() > 500 {
            return Err(AppError::Validation("Custom rule notes must be 500 characters or fewer.".into()));
        }
    }
    let app = {
        let conn = core.db.lock();
        let pid = repo::get_active_profile_id(&conn)?;
        repo::get_protected_app(&conn, app_id, pid)?
            .ok_or_else(|| AppError::NotFound("Protected application not found.".into()))?
    };
    if repo::get_profile(&core.db.lock(), profile_id)?.is_none() {
        return Err(AppError::NotFound("Protection profile not found.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let rule = {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        let rule = repo::upsert_rule(&tx, app_id, profile_id, input)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "app_rule_changed",
                severity: "info",
                description: &format!("Protection rules updated for {}.", app.name),
                app_id: Some(app_id),
                metadata: None,
            },
        )?;
        tx.commit()?;
        rule
    };
    Ok(rule)
}

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

pub fn list_profiles(core: &Core) -> AppResult<Vec<Profile>> {
    let conn = core.db.lock();
    let active = repo::get_active_profile_id(&conn)?;
    repo::list_profiles(&conn, active)
}

fn validate_profile_name(name: &str) -> AppResult<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 40 {
        return Err(AppError::Validation("Profile name must be between 1 and 40 characters.".into()));
    }
    Ok(n.to_string())
}

pub fn create_profile(core: &Core, user_id: i64, input: &ProfileInput, reauth: &ReauthInput) -> AppResult<Profile> {
    let name = validate_profile_name(&input.name)?;
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let description = input.description.as_ref().map(|d| d.trim().chars().take(160).collect::<String>()).filter(|d| !d.is_empty());
    let id = {
        let mut conn = core.db.lock();
        if repo::get_profile_by_name(&conn, &name)?.is_some() {
            return Err(AppError::Validation("A profile with that name already exists.".into()));
        }
        let tx = conn.transaction()?;
        let id = repo::insert_profile(&tx, &name, description.as_deref())?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "settings_changed",
                severity: "info",
                description: &format!("Protection profile created: {name}."),
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
        id
    };
    let conn = core.db.lock();
    let mut p = repo::get_profile(&conn, id)?.ok_or_else(|| AppError::NotFound("Profile not found.".into()))?;
    p.active = repo::get_active_profile_id(&conn)? == id;
    Ok(p)
}

pub fn update_profile(core: &Core, user_id: i64, profile_id: i64, input: &ProfileInput, reauth: &ReauthInput) -> AppResult<Profile> {
    let name = validate_profile_name(&input.name)?;
    let profile = {
        let conn = core.db.lock();
        repo::get_profile(&conn, profile_id)?.ok_or_else(|| AppError::NotFound("Protection profile not found.".into()))?
    };
    if profile.is_default || profile.is_guest {
        return Err(AppError::Validation("Built-in profiles cannot be renamed.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let description = input.description.as_ref().map(|d| d.trim().chars().take(160).collect::<String>()).filter(|d| !d.is_empty());
    {
        let mut conn = core.db.lock();
        if let Some(other) = repo::get_profile_by_name(&conn, &name)? {
            if other.id != profile_id {
                return Err(AppError::Validation("A profile with that name already exists.".into()));
            }
        }
        let tx = conn.transaction()?;
        repo::update_profile(&tx, profile_id, &name, description.as_deref())?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "settings_changed",
                severity: "info",
                description: &format!("Protection profile renamed to {name}."),
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    let conn = core.db.lock();
    let mut p = repo::get_profile(&conn, profile_id)?.ok_or_else(|| AppError::NotFound("Profile not found.".into()))?;
    p.active = repo::get_active_profile_id(&conn)? == profile_id;
    Ok(p)
}

pub fn delete_profile(core: &Core, user_id: i64, profile_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    let profile = {
        let conn = core.db.lock();
        repo::get_profile(&conn, profile_id)?.ok_or_else(|| AppError::NotFound("Protection profile not found.".into()))?
    };
    if profile.is_default {
        return Err(AppError::Validation("The Default profile cannot be deleted.".into()));
    }
    if profile.is_guest {
        return Err(AppError::Validation("The Guest profile cannot be deleted.".into()));
    }
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    let mut conn = core.db.lock();
    if repo::get_active_profile_id(&conn)? == profile_id {
        return Err(AppError::Validation("Switch to another profile before deleting the active profile.".into()));
    }
    let tx = conn.transaction()?;
    repo::delete_profile(&tx, profile_id)?;
    repo::insert_event(
        &tx,
        &repo::NewEvent {
            user_id: Some(user_id),
            event_type: "settings_changed",
            severity: "info",
            description: &format!("Protection profile deleted: {}.", profile.name),
            app_id: None,
            metadata: None,
        },
    )?;
    tx.commit()?;
    Ok(())
}

/// Switch the active profile (also used for Guest mode). Requires re-auth
/// (+ TOTP when MFA is enabled).
pub fn set_active_profile(core: &Core, user_id: i64, profile_id: i64, reauth: &ReauthInput) -> AppResult<Profile> {
    let profile = {
        let conn = core.db.lock();
        repo::get_profile(&conn, profile_id)?.ok_or_else(|| AppError::NotFound("Protection profile not found.".into()))?
    };
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::set_active_profile_id(&tx, profile_id)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "settings_changed",
                severity: "info",
                description: &format!("Active protection profile changed to {}.", profile.name),
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    let conn = core.db.lock();
    let mut p = repo::get_profile(&conn, profile_id)?.ok_or_else(|| AppError::NotFound("Profile not found.".into()))?;
    p.active = true;
    Ok(p)
}

pub fn active_profile(core: &Core) -> AppResult<Profile> {
    let conn = core.db.lock();
    let id = repo::get_active_profile_id(&conn)?;
    let mut p = repo::get_profile(&conn, id)?.ok_or_else(|| AppError::NotFound("Active profile not found.".into()))?;
    p.active = true;
    Ok(p)
}

// ---------------------------------------------------------------------------
// Pause / resume / lock all
// ---------------------------------------------------------------------------

/// Pause protection. Requires primary auth (+ TOTP when MFA is enabled).
pub fn pause_protection(core: &Core, user_id: i64, reauth: &ReauthInput) -> AppResult<()> {
    authentication_service::verify_reauth(core, user_id, reauth, true)?;
    {
        let mut conn = core.db.lock();
        let tx = conn.transaction()?;
        repo::set_protection_paused(&tx, true)?;
        repo::insert_event(
            &tx,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "protection_paused",
                severity: "warning",
                description: "Application protection was paused. Protected apps can launch without authentication until resumed.",
                app_id: None,
                metadata: None,
            },
        )?;
        tx.commit()?;
    }
    notification_service::send_security_email(
        core,
        user_id,
        NotifyCategory::Protection,
        "protection_paused",
        "Protection paused",
        "Application protection was paused for your NEXLOCK account.",
        &["Protected applications can be launched without authentication until protection is resumed.".to_string()],
        "If you did not pause protection, resume it and review your activity log.",
    );
    Ok(())
}

pub fn resume_protection(core: &Core, user_id: i64) -> AppResult<()> {
    let mut conn = core.db.lock();
    let tx = conn.transaction()?;
    repo::set_protection_paused(&tx, false)?;
    repo::insert_event(
        &tx,
        &repo::NewEvent {
            user_id: Some(user_id),
            event_type: "protection_resumed",
            severity: "info",
            description: "Application protection was resumed.",
            app_id: None,
            metadata: None,
        },
    )?;
    tx.commit()?;
    Ok(())
}

pub fn is_protection_paused(core: &Core) -> bool {
    let conn = core.db.lock();
    repo::is_protection_paused(&conn)
}

/// Record a Lock All action. The UI/agent terminates running protected apps.
pub fn lock_all(core: &Core, user_id: Option<i64>) -> AppResult<()> {
    let conn = core.db.lock();
    repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id,
            event_type: "lock_all",
            severity: "info",
            description: "All protected applications were locked.",
            app_id: None,
            metadata: None,
        },
    )?;
    Ok(())
}
