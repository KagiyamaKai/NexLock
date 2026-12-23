import { invoke } from "@tauri-apps/api/core";
import type {
  AddAppInput,
  AgentStatus,
  AppRule,
  AppSettings,
  BootstrapState,
  ChangeEmailStartResult,
  CloudCredentials,
  CloudInboxItem,
  CloudSignInResult,
  CloudSyncStatus,
  DashboardSummary,
  DiscoveredApp,
  EmailNotificationRow,
  EmailSendOutcome,
  EmailVerificationResult,
  EventCounts,
  EventFilter,
  EventPage,
  InAppNotification,
  IntruderCapture,
  LockPromptInfo,
  LoginResult,
  MfaConfirmResult,
  MfaEnrollment,
  MfaStatus,
  NotificationPrefs,
  PasswordChangeInput,
  PasswordStrength,
  PinSetupInput,
  Profile,
  ProtectedApp,
  PublicSettings,
  ReauthInput,
  RecoveryCodeHistoryItem,
  RecoveryCodesResult,
  RecoveryFlowInfo,
  RecoveryFlowState,
  RecoveryStartResult,
  RegisterResult,
  RuleInput,
  SecurityEvent,
  SessionRow,
  SmtpSettingsInput,
  SmtpSettingsPublic,
  SyncQueueRow,
  SyncRunResult,
  SystemInfo,
  UninstallAuthInfo,
  UnlockResult,
  VerifyEmailResult,
} from "./types";

function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  return invoke<T>(cmd, args);
}

export const api = {
  bootstrap: () => call<BootstrapState>("bootstrap"),
  lockoutStatus: () => call<number>("lockout_status"),
  resetLockout: (method: string, code: string) =>
    call<void>("reset_lockout", { method, code }),
  uninstallAuthInfo: () => call<UninstallAuthInfo>("uninstall_auth_info"),
  uninstallSendEmailCode: () => call<EmailVerificationResult>("uninstall_send_email_code"),
  uninstallVerify: (
    method: string,
    credential: string,
    totp?: string | null,
    recoveryCode?: string | null,
    emailCode?: string | null,
  ) =>
    call<void>("uninstall_verify", {
      method,
      credential,
      totp: totp ?? null,
      recoveryCode: recoveryCode ?? null,
      emailCode: emailCode ?? null,
    }),
  uninstallCancel: () => call<void>("uninstall_cancel"),
  quitVerify: (
    method: string,
    credential: string,
    totp?: string | null,
    recoveryCode?: string | null,
  ) =>
    call<void>("quit_verify", {
      method,
      credential,
      totp: totp ?? null,
      recoveryCode: recoveryCode ?? null,
    }),
  quitCancel: () => call<void>("quit_cancel"),
  login: (method: string, credential: string, totp?: string | null) =>
    call<LoginResult>("login", { method, credential, totp: totp ?? null }),
  logout: () => call<void>("logout"),
  setPublicTheme: (theme: string, accent?: string) =>
    call<PublicSettings>("set_public_theme", { theme, accent: accent ?? null }),
  passwordStrength: (password: string) =>
    call<PasswordStrength>("password_strength", { password }),

  register: (email: string, password: string, confirmPassword: string) =>
    call<RegisterResult>("register", { email, password, confirmPassword }),
  resendVerification: () => call<EmailVerificationResult>("resend_verification"),
  verifyEmail: (code: string) => call<VerifyEmailResult>("verify_email", { code }),
  verifyEmailLink: (token: string) => call<VerifyEmailResult>("verify_email_link", { token }),
  beginEmailChange: (reauth: ReauthInput, newEmail: string) =>
    call<ChangeEmailStartResult>("begin_email_change", { reauth, newEmail }),
  resendEmailChange: () => call<ChangeEmailStartResult>("resend_email_change"),
  verifyEmailChange: (code: string) => call<VerifyEmailResult>("verify_email_change", { code }),
  verifyEmailChangeLink: (token: string) =>
    call<VerifyEmailResult>("verify_email_change_link", { token }),
  cancelEmailChange: () => call<void>("cancel_email_change"),

  recoveryStart: (email: string) => call<RecoveryStartResult>("recovery_start", { email }),
  recoveryResendCooldown: () => call<number>("recovery_resend_cooldown"),
  recoveryVerifyEmail: (email: string, code: string) =>
    call<RecoveryFlowState>("recovery_verify_email", { email, code }),
  recoveryVerifyEmailLink: (token: string) =>
    call<RecoveryFlowState>("recovery_verify_email_link", { token }),
  recoveryInspect: (flowToken: string) =>
    call<RecoveryFlowInfo>("recovery_inspect", { flowToken }),
  recoveryVerifyTotp: (flowToken: string, code: string) =>
    call<RecoveryFlowInfo>("recovery_verify_totp", { flowToken, code }),
  recoveryVerifyRecoveryCode: (flowToken: string, code: string) =>
    call<RecoveryFlowInfo>("recovery_verify_recovery_code", { flowToken, code }),
  recoveryComplete: (flowToken: string, newPassword: string, confirmPassword: string) =>
    call<void>("recovery_complete", { flowToken, newPassword, confirmPassword }),
  recoveryCancel: (flowToken: string) => call<void>("recovery_cancel", { flowToken }),

  changePassword: (input: PasswordChangeInput) => call<void>("change_password", { input }),
  setPin: (input: PinSetupInput) => call<void>("set_pin", { input }),
  removePin: (reauth: ReauthInput) => call<void>("remove_pin", { reauth }),
  enableHello: (reauth: ReauthInput) => call<void>("enable_hello", { reauth }),
  disableHello: (reauth: ReauthInput) => call<void>("disable_hello", { reauth }),
  helloAvailability: () => call<boolean>("hello_availability"),
  verifyHelloNow: () => call<boolean>("verify_hello_now"),
  listSessions: () => call<SessionRow[]>("list_sessions"),
  revokeSession: (sessionId: number) => call<void>("revoke_session", { sessionId }),
  revokeOtherSessions: () => call<number>("revoke_other_sessions"),

  mfaStatus: () => call<MfaStatus>("mfa_status"),
  mfaBeginEnrollment: (reauth: ReauthInput) =>
    call<MfaEnrollment>("mfa_begin_enrollment", { reauth }),
  mfaBeginReplace: (reauth: ReauthInput) => call<MfaEnrollment>("mfa_begin_replace", { reauth }),
  mfaCancelEnrollment: () => call<void>("mfa_cancel_enrollment"),
  mfaConfirmEnrollment: (code: string) =>
    call<MfaConfirmResult>("mfa_confirm_enrollment", { code }),
  mfaDisable: (reauth: ReauthInput) => call<void>("mfa_disable", { reauth }),
  mfaRegenerateRecoveryCodes: (reauth: ReauthInput) =>
    call<RecoveryCodesResult>("mfa_regenerate_recovery_codes", { reauth }),
  mfaRecoveryHistory: () => call<RecoveryCodeHistoryItem[]>("mfa_recovery_history"),
  mfaEvents: (limit?: number) => call<SecurityEvent[]>("mfa_events", { limit: limit ?? null }),
  mfaTotpRemaining: () => call<number>("mfa_totp_remaining"),

  getSettings: () => call<AppSettings>("get_settings"),
  updateSettings: (settings: AppSettings, reauth?: ReauthInput | null) =>
    call<AppSettings>("update_settings", { settings, reauth: reauth ?? null }),
  setSidebarCollapsed: (collapsed: boolean) =>
    call<void>("set_sidebar_collapsed", { collapsed }),
  getSmtpSettings: () => call<SmtpSettingsPublic>("get_smtp_settings"),
  saveSmtpSettings: (input: SmtpSettingsInput) =>
    call<SmtpSettingsPublic>("save_smtp_settings", { input }),
  testSmtp: () => call<EmailSendOutcome>("test_smtp"),
  getSmtpOnboarding: () => call<SmtpSettingsPublic>("get_smtp_onboarding"),
  saveSmtpOnboarding: (input: SmtpSettingsInput) =>
    call<SmtpSettingsPublic>("save_smtp_onboarding", { input }),
  testSmtpOnboarding: () => call<EmailSendOutcome>("test_smtp_onboarding"),
  skipSmtpSetup: () => call<void>("skip_smtp_setup"),
  getNotificationPrefs: () => call<NotificationPrefs>("get_notification_prefs"),
  saveNotificationPrefs: (prefs: NotificationPrefs) =>
    call<NotificationPrefs>("save_notification_prefs", { prefs }),

  listApps: (profileId?: number | null) =>
    call<ProtectedApp[]>("list_apps", { profileId: profileId ?? null }),
  scanApps: () => call<DiscoveredApp[]>("scan_apps"),
  addApp: (input: AddAppInput) => call<ProtectedApp>("add_app", { input }),
  addDiscoveredApps: (inputs: AddAppInput[]) =>
    call<ProtectedApp[]>("add_discovered_apps", { inputs }),
  removeApp: (appId: number, reauth: ReauthInput) =>
    call<void>("remove_app", { appId, reauth }),
  setAppEnabled: (appId: number, enabled: boolean, reauth: ReauthInput) =>
    call<ProtectedApp>("set_app_enabled", { appId, enabled, reauth }),
  updateApp: (appId: number, input: AddAppInput, reauth?: ReauthInput | null) =>
    call<ProtectedApp>("update_app", { appId, input, reauth: reauth ?? null }),
  getAppRule: (appId: number, profileId?: number | null) =>
    call<AppRule>("get_app_rule", { appId, profileId: profileId ?? null }),
  saveRule: (
    appId: number,
    input: RuleInput,
    profileId?: number | null,
    reauth?: ReauthInput | null,
  ) => call<AppRule>("save_rule", { appId, input, profileId: profileId ?? null, reauth: reauth ?? null }),
  listProfiles: () => call<Profile[]>("list_profiles"),
  createProfile: (input: { name: string; description?: string | null }, reauth: ReauthInput) =>
    call<Profile>("create_profile", { input, reauth }),
  updateProfile: (
    profileId: number,
    input: { name: string; description?: string | null },
    reauth: ReauthInput,
  ) => call<Profile>("update_profile", { profileId, input, reauth }),
  deleteProfile: (profileId: number, reauth: ReauthInput) =>
    call<void>("delete_profile", { profileId, reauth }),
  setActiveProfile: (profileId: number, reauth: ReauthInput) =>
    call<Profile>("set_active_profile", { profileId, reauth }),
  pauseProtection: (reauth: ReauthInput) => call<void>("pause_protection", { reauth }),
  resumeProtection: () => call<void>("resume_protection"),
  lockAll: () => call<void>("lock_all"),

  dashboard: () => call<DashboardSummary>("dashboard"),
  listEvents: (filter: EventFilter) => call<EventPage>("list_events", { filter }),
  eventCounts: () => call<EventCounts>("event_counts"),
  exportEvents: (filter: EventFilter, format: string) =>
    call<string>("export_events", { filter, format }),
  listNotifications: (limit?: number) =>
    call<InAppNotification[]>("list_notifications", { limit: limit ?? null }),
  unreadNotifications: () => call<number>("unread_notifications"),
  markNotificationsRead: () => call<void>("mark_notifications_read"),
  emailLog: (limit?: number) => call<EmailNotificationRow[]>("email_log", { limit: limit ?? null }),

  agentStatus: () => call<AgentStatus | null>("agent_status"),
  agentStart: () => call<AgentStatus>("agent_start"),
  agentGetPending: () => call<LockPromptInfo | null>("agent_get_pending"),
  agentSubmitUnlock: (
    requestId: string,
    method: string,
    credential: string,
    totp?: string | null,
  ) => call<UnlockResult>("agent_submit_unlock", { requestId, method, credential, totp: totp ?? null }),
  agentDismissPrompt: (requestId: string) =>
    call<void>("agent_dismiss_prompt", { requestId }),
  agentSetAutostart: (enabled: boolean) => call<void>("agent_set_autostart", { enabled }),
  agentInstallElevated: () => call<string>("agent_install_elevated"),
  agentRemoveElevated: () => call<void>("agent_remove_elevated"),
  guardServiceInstall: () => call<string>("guard_service_install"),
  guardServiceRemove: () => call<void>("guard_service_remove"),
  guardServiceStart: () => call<void>("guard_service_start"),
  guardServiceDiagnose: () =>
    call<{ installed: boolean; running: boolean; detail: string }>("guard_service_diagnose"),
  appElevated: () => call<boolean>("app_elevated"),
  relaunchAsAdmin: () => call<void>("relaunch_as_admin"),

  cloudStatus: () => call<CloudSyncStatus>("cloud_status"),
  cloudSetServer: (serverUrl: string) =>
    call<CloudSyncStatus>("cloud_set_server", { input: { serverUrl } }),
  cloudSignIn: (credentials: CloudCredentials) =>
    call<CloudSignInResult>("cloud_sign_in", { credentials }),
  cloudRegister: (credentials: CloudCredentials) =>
    call<CloudSignInResult>("cloud_register", { credentials }),
  cloudSignOut: () => call<CloudSyncStatus>("cloud_sign_out"),
  cloudSyncNow: () => call<SyncRunResult>("cloud_sync_now"),
  cloudQueue: (limit?: number) => call<SyncQueueRow[]>("cloud_queue", { limit: limit ?? null }),
  cloudInbox: (limit?: number) => call<CloudInboxItem[]>("cloud_inbox", { limit: limit ?? null }),

  systemInfo: () => call<SystemInfo>("system_info"),
  cameraAvailable: () => call<boolean>("camera_available"),
  intruderCaptures: () => call<IntruderCapture[]>("intruder_captures"),
  intruderCaptureData: (id: string) => call<string>("intruder_capture_data", { id }),
  intruderCaptureDelete: (id: string) => call<void>("intruder_capture_delete", { id }),
  intruderCapturesClear: () => call<number>("intruder_captures_clear"),
  intruderCaptureTest: () => call<IntruderCapture>("intruder_capture_test"),
  intruderCaptureTestEmail: () =>
    call<{ capture: IntruderCapture; emailSent: boolean; emailError: string | null }>(
      "intruder_capture_test_email",
    ),
  getIntruderCaptureOnboarding: () => call<boolean>("get_intruder_capture_onboarding"),
  setIntruderCaptureOnboarding: (enabled: boolean) =>
    call<boolean>("set_intruder_capture_onboarding", { enabled }),
  openSupportUrl: () => call<void>("open_support_url"),
  openGithubUrl: () => call<void>("open_github_url"),
  appIconData: (appId: number) => call<string | null>("app_icon_data", { appId }),
  iconDataByPath: (iconPath: string) => call<string | null>("icon_data_by_path", { iconPath }),
};

export function errorMessage(e: unknown): string {
  if (typeof e === "string") return e;
  if (e && typeof e === "object" && "message" in e) return String((e as { message: unknown }).message);
  return String(e);
}
