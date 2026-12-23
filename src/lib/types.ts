export interface PublicSettings {
  theme: "light" | "dark" | "system";
  accent: string;
  sidebarCollapsed: boolean;
  reduceAnimations: boolean;
  language: string;
}

export interface UninstallAuthInfo {
  hasAccount: boolean;
  email: string | null;
  mfaEnabled: boolean;
  pinEnabled: boolean;
  helloEnabled: boolean;
  helloAvailable: boolean;
  emailRequired: boolean;
  smtpConfigured: boolean;
}

export interface BootstrapState {
  hasAccount: boolean;
  email: string | null;
  emailVerified: boolean;
  pendingEmail: string | null;
  publicSettings: PublicSettings;
  appVersion: string;
  helloAvailable: boolean;
  agentRunning: boolean;
  mfaEnabled: boolean;
  pinEnabled: boolean;
  helloEnabled: boolean;
  recoveryFlowAvailable: boolean;
  mfaRequiredForUnlock: boolean;
  smtpConfigured: boolean;
  smtpSkipped: boolean;
  cloudEnabled: boolean;
  cloudSignedIn: boolean;
}

export interface LoginResult {
  sessionToken: string;
  expiresAt: string;
  email: string;
  emailVerified: boolean;
  mfaEnabled: boolean;
  emailConfigured: boolean;
}

export interface PasswordStrength {
  score: number;
  label: string;
  suggestions: string[];
  valid: boolean;
}

export interface RegisterResult {
  email: string;
  emailSent: boolean;
  sendError: string | null;
  resendInSeconds: number;
}

export interface VerifyEmailResult {
  email: string;
  verified: boolean;
}

export interface EmailVerificationResult {
  emailSent: boolean;
  sendError: string | null;
  resendInSeconds: number;
}

export interface ChangeEmailStartResult {
  newEmail: string;
  resendInSeconds: number;
  emailSent: boolean;
  sendError: string | null;
}

export interface ReauthInput {
  method: "password" | "pin" | "hello";
  credential: string;
  totp?: string | null;
}

export interface MfaStatus {
  enabled: boolean;
  enrolledAt: string | null;
  lastVerifiedAt: string | null;
  remainingRecoveryCodes: number;
  totalRecoveryCodes: number;
  pendingEnrollment: boolean;
  requiredForUnlock: boolean;
}

export interface MfaEnrollment {
  secret: string;
  otpauthUrl: string;
  qrSvg: string;
  account: string;
  issuer: string;
}

export interface MfaConfirmResult {
  enabled: boolean;
  replaced: boolean;
  recoveryCodes: string[] | null;
  recoveryInSeconds: number;
}

export interface RecoveryCodesResult {
  codes: string[];
}

export interface RecoveryCodeHistoryItem {
  createdAt: string;
  total: number;
  remaining: number;
}

export interface RecoveryStartResult {
  message: string;
  resendInSeconds: number;
  mfaEnabled: boolean;
}

export interface RecoveryFlowState {
  flowToken: string;
  mfaEnabled: boolean;
  email: string;
}

export interface RecoveryFlowInfo {
  email: string;
  mfaEnabled: boolean;
  emailVerified: boolean;
  mfaVerified: boolean;
  expired: boolean;
  remainingSeconds: number;
}

export interface SmtpSettingsPublic {
  host: string;
  port: number;
  tlsMode: string;
  username: string;
  senderEmail: string;
  senderName: string;
  passwordConfigured: boolean;
  configured: boolean;
  source: string;
}

export interface SmtpSettingsInput {
  host: string;
  port: number;
  tlsMode: string;
  username: string;
  password?: string | null;
  senderEmail: string;
  senderName: string;
}

export interface EmailSendOutcome {
  ok?: boolean;
  sent?: boolean;
  message?: string;
  [key: string]: unknown;
}

export interface NotificationPrefs {
  authAlerts: boolean;
  suspiciousActivity: boolean;
  recoveryNotifications: boolean;
  protectionAlerts: boolean;
  emailEnabled: boolean;
  inAppEnabled: boolean;
  updatedAt: string;
}

export interface AppSettings {
  theme: "light" | "dark" | "system";
  accent: string;
  sidebarCollapsed: boolean;
  reduceAnimations: boolean;
  language: string;
  defaultPage: string;
  startWithWindows: boolean;
  minimizeToTray: boolean;
  sessionTimeoutMinutes: number;
  failedAttemptLimit: number;
  lockoutDurationMinutes: number;
  emailCodeExpiryMinutes: number;
  resetCodeExpiryMinutes: number;
  resendCooldownSeconds: number;
  requireMfaForUnlock: boolean;
  requireReauthSensitive: boolean;
  requireEmailForUninstall: boolean;
  intruderCaptureEnabled: boolean;
  intruderCaptureThreshold: number;
  intruderRetentionLimit: number;
  tamperGuardEnabled: boolean;
}

export interface AppRule {
  id: number;
  appId: number;
  profileId: number;
  requireAuthOnLaunch: boolean;
  lockAfterInactivityMinutes: number | null;
  lockAfterTimeoutMinutes: number | null;
  requireAuthAfterStartup: boolean;
  schedule: string | null;
  customRules: string | null;
  updatedAt: string;
}

export interface RuleInput {
  requireAuthOnLaunch: boolean;
  requireAuthAfterStartup: boolean;
  lockAfterInactivityMinutes: number | null;
  lockAfterTimeoutMinutes: number | null;
  schedule: string | null;
  customRules: string | null;
}

export interface ProtectedApp {
  id: number;
  name: string;
  exePath: string;
  exeName: string;
  publisher: string | null;
  category: string;
  iconPath: string | null;
  source: string;
  enabled: boolean;
  isLocked: boolean;
  exeSha256: string | null;
  pathVerified: boolean;
  addedAt: string;
  updatedAt: string;
  rule?: AppRule | null;
  running: boolean;
}

export interface DiscoveredApp {
  name: string;
  exePath: string;
  exeName: string;
  publisher: string | null;
  category: string;
  iconPath: string | null;
  source: string;
}

export interface AddAppInput {
  exePath: string;
  name?: string | null;
  category?: string | null;
  source?: string | null;
  publisher?: string | null;
}

export interface Profile {
  id: number;
  name: string;
  description: string | null;
  isDefault: boolean;
  isGuest: boolean;
  createdAt: string;
  updatedAt: string;
  active: boolean;
}

export interface SecurityEvent {
  id: number;
  userId: number | null;
  eventType: string;
  severity: "info" | "warning" | "critical" | string;
  description: string;
  appId: number | null;
  appName: string | null;
  metadata: string | null;
  createdAt: string;
}

export interface EventFilter {
  search?: string | null;
  eventTypes?: string[] | null;
  severity?: string | null;
  from?: string | null;
  to?: string | null;
  limit?: number | null;
  offset?: number | null;
}

export interface EventPage {
  items: SecurityEvent[];
  total: number;
  limit: number;
  offset: number;
}

export interface EventCounts {
  total: number;
  info: number;
  warning: number;
  critical: number;
}

export interface InAppNotification {
  id: number;
  eventType: string;
  severity: string;
  title: string;
  description: string;
  read: boolean;
  createdAt: string;
}

export interface EmailNotificationRow {
  id: number;
  notificationType: string;
  recipientEmail: string;
  subject: string;
  deliveryStatus: string;
  error: string | null;
  createdAt: string;
  deliveredAt: string | null;
}

export interface DashboardSummary {
  protectedCount: number;
  unprotectedCount: number;
  totalApps: number;
  enabledApps: number;
  authMethods: string[];
  pinEnabled: boolean;
  helloEnabled: boolean;
  mfaEnabled: boolean;
  helloAvailable: boolean;
  email: string;
  emailVerified: boolean;
  lastEvent: SecurityEvent | null;
  recentEvents: SecurityEvent[];
  activeProfileName: string;
  activeProfileId: number;
  agentRunning: boolean;
  agentPaused: boolean;
  agentElevated: boolean;
  unreadNotifications: number;
  mfaRequiredForUnlock: boolean;
  emailConfigured: boolean;
}

export interface SessionRow {
  id: number;
  deviceLabel: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revokedAt: string | null;
  current: boolean;
  active: boolean;
}

export interface AgentStatus {
  running: boolean;
  elevated: boolean;
  paused: boolean;
  profile: string;
  protectedCount: number;
  pendingAppId: number | null;
  pendingAppName: string | null;
  pendingRequestId: string | null;
  autostartEnabled: boolean;
  elevatedTaskInstalled: boolean;
  guardServiceInstalled: boolean;
  guardServiceRunning: boolean;
}

export interface LockPromptInfo {
  appId: number;
  appName: string;
  appPath: string;
  requestId: string;
  methods: string[];
  pinEnabled: boolean;
  helloEnabled: boolean;
  helloAvailable: boolean;
  mfaRequired: boolean;
  lockedOutSeconds: number;
  lockedOutMessage: string | null;
}

export interface UnlockResult {
  ok: boolean;
  message: string;
  remainingAttempts: number | null;
  lockedOutSeconds: number | null;
}

export interface SystemInfo {
  appVersion: string;
  osName: string;
  osVersion: string;
  webview2Version: string | null;
  dataDir: string;
  dbPath: string;
  agentPath: string;
}

export interface CloudSyncStatus {
  enabled: boolean;
  signedIn: boolean;
  email: string | null;
  serverUrl: string | null;
  online: boolean;
  lastSyncAt: string | null;
  lastAttemptAt: string | null;
  lastError: string | null;
  pendingEvents: number;
  failedEvents: number;
  syncedEvents: number;
  state: string;
}

export interface CloudSignInResult {
  email: string;
  cloudUserId: string;
  status: CloudSyncStatus;
}

export interface SyncRunResult {
  status: CloudSyncStatus;
  pushed: number;
  pulled: number;
  conflicts: number;
}

export interface SyncQueueRow {
  id: number;
  eventId: string;
  entityType: string;
  entityId: string;
  operation: string;
  payload: string;
  clientUpdatedAt: string;
  status: string;
  attempts: number;
  nextAttemptAt: string | null;
  lastAttemptAt: string | null;
  lastError: string | null;
  serverSequence: number | null;
  createdAt: string;
  syncedAt: string | null;
}

export interface CloudInboxItem {
  eventId: string;
  entityType: string;
  entityId: string;
  operation: string;
  payload: unknown;
  clientUpdatedAt: string;
  serverSequence: number;
  receivedAt: string;
}

export interface CloudCredentials {
  email: string;
  password: string;
  serverUrl?: string | null;
}

export interface PasswordChangeInput {
  currentPassword: string;
  newPassword: string;
  confirmPassword: string;
  totp?: string | null;
}

export interface PinSetupInput {
  currentCredential: string;
  currentMethod?: string | null;
  totp?: string | null;
  newPin: string;
  confirmPin: string;
}

export interface IntruderCapture {
  id: string;
  fileName: string;
  capturedAt: string;
  sizeBytes: number;
  reason: string;
}
