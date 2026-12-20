---
title: Tauri Shell
tags:
  - nexlock
  - architecture
---

# Tauri Shell (`src-tauri/` -> `NEXLOCK.exe`)

Part of [[00 Home]]. Source: `src-tauri/src/lib.rs`, `tauri.conf.json`,
`capabilities/default.json`.

## State and session

```rust
pub struct AppState {
    core: Arc<Core>,
    session: Mutex<Option<ActiveSession { token, user_id, email }>>,
}
```

- The session token lives **only in memory** in the backend; it is never
  exposed to the frontend or stored in `localStorage`.
- `uid(&state)` validates the token via `authentication_service::validate_session`
  on every authenticated command; expired sessions return an "Unlock NEXLOCK"
  error and the UI returns to the unlock screen.

## Commands (~95 `#[tauri::command]` handlers)

| Group | Commands |
| --- | --- |
| Bootstrap / session | `bootstrap`, `login`, `logout`, `set_public_theme`, `password_strength` |
| Registration / email | `register`, `resend_verification`, `verify_email`, `verify_email_link`, `begin_email_change`, `resend_email_change`, `verify_email_change`, `verify_email_change_link`, `cancel_email_change` |
| Recovery | `recovery_start`, `recovery_resend_cooldown`, `recovery_verify_email`, `recovery_verify_email_link`, `recovery_inspect`, `recovery_verify_totp`, `recovery_verify_recovery_code`, `recovery_complete`, `recovery_cancel` |
| Account / auth methods | `change_password`, `set_pin`, `remove_pin`, `enable_hello`, `disable_hello`, `hello_availability`, `verify_hello_now`, `list_sessions`, `revoke_session`, `revoke_other_sessions` |
| Google MFA | `mfa_status`, `mfa_begin_enrollment`, `mfa_begin_replace`, `mfa_cancel_enrollment`, `mfa_confirm_enrollment`, `mfa_disable`, `mfa_regenerate_recovery_codes`, `mfa_recovery_history`, `mfa_events`, `mfa_totp_remaining` |
| Settings / email | `get_settings`, `update_settings`, `set_sidebar_collapsed`, `get_smtp_settings`, `save_smtp_settings`, `test_smtp`, `get_notification_prefs`, `save_notification_prefs` |
| Applications / protection | `list_apps`, `scan_apps`, `add_app`, `add_discovered_apps`, `remove_app`, `set_app_enabled`, `update_app`, `get_app_rule`, `save_rule`, `list_profiles`, `create_profile`, `update_profile`, `delete_profile`, `set_active_profile`, `pause_protection`, `resume_protection`, `lock_all`, `app_icon_data` |
| Monitoring / notifications | `dashboard`, `list_events`, `event_counts`, `export_events`, `list_notifications`, `unread_notifications`, `mark_notifications_read`, `email_log` |
| Agent | `agent_status`, `agent_start`, `agent_get_pending`, `agent_submit_unlock`, `agent_dismiss_prompt`, `agent_set_autostart`, `agent_install_elevated`, `agent_remove_elevated` |
| Cloud sync | `cloud_status`, `cloud_set_server`, `cloud_sign_in`, `cloud_register`, `cloud_sign_out`, `cloud_sync_now`, `cloud_queue`, `cloud_inbox` |
| System | `system_info`, `intruder_captures` (always empty; not implemented) |

## Events emitted to the frontend

- `session-changed`
- `cloud-sync` (payload: `SyncRunResult`)
- `hello-verified`
- `lock-prompt`
- `deep-link` (`{ kind, token }` from `nexlock://verify-email|recovery|email-change/<token>`)

## Background behaviour

- **Tray**: menu `Open NEXLOCK`, `Lock all protected apps`, `Quit NEXLOCK`;
  left click shows the main window. Close hides to tray when
  `minimize_to_tray` is enabled.
- **Agent**: started ~600 ms after launch (`ensure_agent_running`), then a
  30 s loop checks whether a non-forced cloud sync is needed.
- **Sync trigger**: `trigger_sync(app, force)` guarded by
  `SYNC_RUNNING: AtomicBool`; local mutations call `maybe_sync`.
- **Autostart**: toggling `startWithWindows` in settings writes/removes the
  HKCU `Run\NEXLOCK` entry (`startup::set_start_with_windows`); agent autostart
  uses `Run\NEXLOCK Agent`.
- **Elevated task**: `agent_install_elevated` runs `schtasks /Create ... /RL HIGHEST`
  (UAC prompt), `agent_remove_elevated` deletes it.

## Capabilities (`capabilities/default.json`)

Windows `main`, `lock-prompt`; permissions `core:default`, window
show/hide/close/set-focus, `dialog:default`, `deep-link:default`.

Deep-link plugin config in `tauri.conf.json`: scheme `nexlock`.

Related: [[IPC Protocol]] · [[Frontend]] · [[Sync Queue]] · [[Runtime Processes]]
