use serde::{Deserialize, Serialize};

pub const APP_CATEGORIES: &[&str] = &[
    "Browsers",
    "Communication",
    "Games",
    "Productivity",
    "Development",
    "Utilities",
    "Custom",
];

pub fn normalize_category(input: &str) -> String {
    APP_CATEGORIES
        .iter()
        .find(|c| c.eq_ignore_ascii_case(input.trim()))
        .map(|c| c.to_string())
        .unwrap_or_else(|| "Custom".to_string())
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub email_verified: bool,
    pub email_verified_at: Option<String>,
    pub password_hash: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct AuthMethodRow {
    pub method: String,
    pub enabled: bool,
    pub secret_hash: Option<String>,
    pub configured_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct MfaRow {
    pub enabled: bool,
    pub encrypted_totp_secret: Option<Vec<u8>>,
    pub enrolled_at: Option<String>,
    pub last_accepted_counter: Option<i64>,
    pub last_verified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    pub id: i64,
    pub app_id: i64,
    pub profile_id: i64,
    pub require_auth_on_launch: bool,
    pub lock_after_inactivity_minutes: Option<i64>,
    pub lock_after_timeout_minutes: Option<i64>,
    pub require_auth_after_startup: bool,
    pub schedule: Option<String>,
    pub custom_rules: Option<String>,
    pub updated_at: String,
}

impl AppRule {
    pub fn default_for(app_id: i64, profile_id: i64) -> Self {
        AppRule {
            id: 0,
            app_id,
            profile_id,
            require_auth_on_launch: true,
            lock_after_inactivity_minutes: None,
            lock_after_timeout_minutes: None,
            require_auth_after_startup: false,
            schedule: None,
            custom_rules: None,
            updated_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleInput {
    pub require_auth_on_launch: bool,
    pub require_auth_after_startup: bool,
    pub lock_after_inactivity_minutes: Option<i64>,
    pub lock_after_timeout_minutes: Option<i64>,
    pub schedule: Option<String>,
    pub custom_rules: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedApp {
    pub id: i64,
    pub name: String,
    pub exe_path: String,
    pub exe_name: String,
    pub publisher: Option<String>,
    pub category: String,
    pub icon_path: Option<String>,
    pub source: String,
    pub enabled: bool,
    pub is_locked: bool,
    pub exe_sha256: Option<String>,
    pub path_verified: bool,
    pub added_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub rule: Option<AppRule>,
    #[serde(default)]
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub is_default: bool,
    pub is_guest: bool,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityEvent {
    pub id: i64,
    pub user_id: Option<i64>,
    pub event_type: String,
    pub severity: String,
    pub description: String,
    pub app_id: Option<i64>,
    pub app_name: Option<String>,
    pub metadata: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthAttemptRow {
    pub id: i64,
    pub identifier: String,
    pub method: String,
    pub success: bool,
    pub source: String,
    pub failure_reason: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRow {
    pub id: i64,
    pub device_label: String,
    pub created_at: String,
    pub last_seen_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPrefs {
    pub auth_alerts: bool,
    pub suspicious_activity: bool,
    pub recovery_notifications: bool,
    pub protection_alerts: bool,
    pub email_enabled: bool,
    pub in_app_enabled: bool,
    pub updated_at: String,
}

impl Default for NotificationPrefs {
    fn default() -> Self {
        NotificationPrefs {
            auth_alerts: true,
            suspicious_activity: true,
            recovery_notifications: true,
            protection_alerts: true,
            email_enabled: true,
            in_app_enabled: true,
            updated_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailNotificationRow {
    pub id: i64,
    pub notification_type: String,
    pub recipient_email: String,
    pub subject: String,
    pub delivery_status: String,
    pub error: Option<String>,
    pub created_at: String,
    pub delivered_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredApp {
    pub name: String,
    pub exe_path: String,
    pub exe_name: String,
    pub publisher: Option<String>,
    pub category: String,
    pub icon_path: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InAppNotification {
    pub id: i64,
    pub event_type: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub read: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailVerificationResult {
    pub email_sent: bool,
    pub send_error: Option<String>,
    pub resend_in_seconds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSummary {
    pub protected_count: i64,
    pub unprotected_count: i64,
    pub total_apps: i64,
    pub enabled_apps: i64,
    pub auth_methods: Vec<String>,
    pub pin_enabled: bool,
    pub hello_enabled: bool,
    pub mfa_enabled: bool,
    pub hello_available: bool,
    pub email: String,
    pub email_verified: bool,
    pub last_event: Option<SecurityEvent>,
    pub recent_events: Vec<SecurityEvent>,
    pub active_profile_name: String,
    pub active_profile_id: i64,
    pub agent_running: bool,
    pub agent_paused: bool,
    pub agent_elevated: bool,
    pub unread_notifications: i64,
    pub mfa_required_for_unlock: bool,
    pub email_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventFilter {
    pub search: Option<String>,
    pub event_types: Option<Vec<String>>,
    pub severity: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPage {
    pub items: Vec<SecurityEvent>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// All non-secret application settings exposed to the authenticated UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub theme: String,
    pub accent: String,
    pub sidebar_collapsed: bool,
    pub reduce_animations: bool,
    pub language: String,
    pub default_page: String,
    pub start_with_windows: bool,
    pub minimize_to_tray: bool,
    pub session_timeout_minutes: i64,
    pub failed_attempt_limit: i64,
    pub lockout_duration_minutes: i64,
    pub email_code_expiry_minutes: i64,
    pub reset_code_expiry_minutes: i64,
    pub resend_cooldown_seconds: i64,
    pub require_mfa_for_unlock: bool,
    pub require_reauth_sensitive: bool,
    pub require_email_for_uninstall: bool,
    pub intruder_capture_enabled: bool,
    pub intruder_capture_threshold: i64,
    pub intruder_retention_limit: i64,
    pub tamper_guard_enabled: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        AppSettings {
            theme: "system".into(),
            accent: "blue".into(),
            sidebar_collapsed: false,
            reduce_animations: false,
            language: "en".into(),
            default_page: "dashboard".into(),
            start_with_windows: true,
            minimize_to_tray: true,
            session_timeout_minutes: 30,
            failed_attempt_limit: 5,
            lockout_duration_minutes: 5,
            email_code_expiry_minutes: 10,
            reset_code_expiry_minutes: 15,
            resend_cooldown_seconds: 60,
            require_mfa_for_unlock: false,
            require_reauth_sensitive: true,
            require_email_for_uninstall: false,
            intruder_capture_enabled: false,
            intruder_capture_threshold: 5,
            intruder_retention_limit: 20,
            tamper_guard_enabled: false,
        }
    }
}

/// Subset of settings safe to expose before authentication (theme etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicSettings {
    pub theme: String,
    pub accent: String,
    pub sidebar_collapsed: bool,
    pub reduce_animations: bool,
    pub language: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallAuthInfo {
    pub has_account: bool,
    pub email: Option<String>,
    pub mfa_enabled: bool,
    pub pin_enabled: bool,
    pub hello_enabled: bool,
    pub hello_available: bool,
    pub email_required: bool,
    pub smtp_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapState {
    pub has_account: bool,
    pub email: Option<String>,
    pub email_verified: bool,
    pub pending_email: Option<String>,
    pub public_settings: PublicSettings,
    pub app_version: String,
    pub hello_available: bool,
    pub agent_running: bool,
    pub mfa_enabled: bool,
    pub pin_enabled: bool,
    pub hello_enabled: bool,
    pub recovery_flow_available: bool,
    pub mfa_required_for_unlock: bool,
    pub smtp_configured: bool,
    pub smtp_skipped: bool,
    pub cloud_enabled: bool,
    pub cloud_signed_in: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginResult {
    pub session_token: String,
    pub expires_at: String,
    pub email: String,
    pub email_verified: bool,
    pub mfa_enabled: bool,
    pub email_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaStatus {
    pub enabled: bool,
    pub enrolled_at: Option<String>,
    pub last_verified_at: Option<String>,
    pub remaining_recovery_codes: i64,
    pub total_recovery_codes: i64,
    pub pending_enrollment: bool,
    pub required_for_unlock: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaEnrollment {
    pub secret: String,
    pub otpauth_url: String,
    pub qr_svg: String,
    pub account: String,
    pub issuer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodesResult {
    pub codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryStartResult {
    pub message: String,
    pub resend_in_seconds: i64,
    pub mfa_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryFlowState {
    pub flow_token: String,
    pub mfa_enabled: bool,
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmtpSettingsPublic {
    pub host: String,
    pub port: i64,
    pub tls_mode: String,
    pub username: String,
    pub sender_email: String,
    pub sender_name: String,
    pub password_configured: bool,
    pub configured: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmtpSettingsInput {
    pub host: String,
    pub port: i64,
    pub tls_mode: String,
    pub username: String,
    pub password: Option<String>,
    pub sender_email: String,
    pub sender_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    #[serde(default)]
    pub pid: u32,
    pub running: bool,
    pub elevated: bool,
    pub paused: bool,
    pub profile: String,
    pub protected_count: u32,
    pub pending_app_id: Option<i64>,
    pub pending_app_name: Option<String>,
    pub pending_request_id: Option<String>,
    pub autostart_enabled: bool,
    pub elevated_task_installed: bool,
    #[serde(default)]
    pub guard_service_installed: bool,
    #[serde(default)]
    pub guard_service_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockPromptInfo {
    pub app_id: i64,
    pub app_name: String,
    pub app_path: String,
    pub request_id: String,
    pub methods: Vec<String>,
    pub pin_enabled: bool,
    pub hello_enabled: bool,
    pub hello_available: bool,
    pub mfa_required: bool,
    pub locked_out_seconds: i64,
    pub locked_out_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockResult {
    pub ok: bool,
    pub message: String,
    pub remaining_attempts: Option<u32>,
    pub locked_out_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub app_version: String,
    pub os_name: String,
    pub os_version: String,
    pub webview2_version: Option<String>,
    pub data_dir: String,
    pub db_path: String,
    pub agent_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntruderCapture {
    pub id: String,
    pub file_name: String,
    pub captured_at: String,
    pub size_bytes: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEmailStartResult {
    pub new_email: String,
    pub resend_in_seconds: i64,
    pub email_sent: bool,
    pub send_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResult {
    pub email: String,
    pub email_sent: bool,
    pub send_error: Option<String>,
    pub resend_in_seconds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyEmailResult {
    pub email: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaConfirmResult {
    pub enabled: bool,
    pub replaced: bool,
    /// Present only when MFA was just enabled for the first time (shown once).
    pub recovery_codes: Option<Vec<String>>,
    pub recovery_in_seconds: i64,
}

/// Fresh re-authentication input collected by the UI for sensitive operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReauthInput {
    /// `password`, `pin`, or `hello`.
    pub method: String,
    pub credential: String,
    /// Current TOTP code, required when MFA is enabled and the operation needs it.
    #[serde(default)]
    pub totp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChangeInput {
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
    #[serde(default)]
    pub totp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinSetupInput {
    pub current_credential: String,
    #[serde(default)]
    pub current_method: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    pub new_pin: String,
    pub confirm_pin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodeHistoryItem {
    pub created_at: String,
    pub total: i64,
    pub remaining: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncStatus {
    pub enabled: bool,
    pub signed_in: bool,
    pub email: Option<String>,
    pub server_url: Option<String>,
    pub online: bool,
    pub last_sync_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub last_error: Option<String>,
    pub pending_events: i64,
    pub failed_events: i64,
    pub synced_events: i64,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSignInResult {
    pub email: String,
    pub cloud_user_id: String,
    pub status: CloudSyncStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRunResult {
    pub status: CloudSyncStatus,
    pub pushed: i64,
    pub pulled: i64,
    pub conflicts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudEventAck {
    pub event_id: String,
    pub status: String,
    pub server_sequence: Option<i64>,
    pub conflict: bool,
    pub server_updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudPullItem {
    pub event_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub operation: String,
    pub payload: serde_json::Value,
    pub client_updated_at: String,
    pub server_sequence: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudPushItem {
    pub event_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub operation: String,
    pub payload: serde_json::Value,
    pub client_updated_at: String,
}

/// Details of an in-progress password recovery flow (no secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryFlowInfo {
    pub email: String,
    pub mfa_enabled: bool,
    pub email_verified: bool,
    pub mfa_verified: bool,
    pub expired: bool,
    pub remaining_seconds: i64,
}

/// Local row in the pending cloud sync queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncQueueRow {
    pub id: i64,
    pub event_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub operation: String,
    pub payload: String,
    pub client_updated_at: String,
    pub status: String,
    pub attempts: i64,
    pub next_attempt_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub last_error: Option<String>,
    pub server_sequence: Option<i64>,
    pub created_at: String,
    pub synced_at: Option<String>,
}

/// Item pulled from the cloud (stored in the local cloud inbox).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudInboxItem {
    pub event_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub operation: String,
    pub payload: serde_json::Value,
    pub client_updated_at: String,
    pub server_sequence: i64,
    pub received_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddAppInput {
    pub exe_path: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudCredentials {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub server_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudServerInput {
    pub server_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventCounts {
    pub total: i64,
    pub info: i64,
    pub warning: i64,
    pub critical: i64,
}
