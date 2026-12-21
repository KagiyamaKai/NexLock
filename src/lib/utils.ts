import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function parseDate(iso: string | null | undefined): Date | null {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDateTime(iso: string | null | undefined): string {
  const d = parseDate(iso);
  if (!d) return "-";
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function relativeTime(iso: string | null | undefined): string {
  const d = parseDate(iso);
  if (!d) return "-";
  const diff = Math.max(0, Date.now() - d.getTime());
  const sec = Math.floor(diff / 1000);
  if (sec < 45) return "just now";
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min} min ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} h ago`;
  const day = Math.floor(hr / 24);
  if (day < 30) return `${day} d ago`;
  return d.toLocaleDateString();
}

export function formatSeconds(total: number): string {
  const s = Math.max(0, Math.floor(total));
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m >= 60) {
    const h = Math.floor(m / 60);
    return `${h}:${String(m % 60).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
  }
  return `${m}:${String(r).padStart(2, "0")}`;
}

export function formatLockout(total: number): string {
  const secs = Math.max(1, Math.floor(total));
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  if (mins > 0) return `${mins}m ${String(rem).padStart(2, "0")}s`;
  return `${secs}s`;
}

const EVENT_LABELS: Record<string, string> = {
  account_created: "Account created",
  email_verification_sent: "Verification email sent",
  email_verified: "Email verified",
  email_change_requested: "Email change requested",
  email_changed: "Email changed",
  login_success: "Unlock succeeded",
  login_failed: "Unlock failed",
  auth_locked_out: "Authentication locked out",
  auth_lockout_reset: "Lockout timer reset",
  uninstall_authorized: "Uninstall authorized",
  uninstall_denied: "Uninstall denied",
  password_changed: "Password changed",
  password_reset_completed: "Password reset completed",
  pin_set: "PIN set",
  pin_changed: "PIN changed",
  pin_removed: "PIN removed",
  pin_failed: "PIN verification failed",
  hello_verified: "Windows Hello verified",
  hello_failed: "Windows Hello failed",
  mfa_enrolled: "Google Authenticator enabled",
  mfa_verified: "Authenticator code verified",
  mfa_failed: "Authenticator code failed",
  mfa_disabled: "Google Authenticator disabled",
  mfa_replaced: "Authenticator replaced",
  recovery_code_used: "Recovery code used",
  recovery_codes_regenerated: "Recovery codes regenerated",
  recovery_email_sent: "Recovery email sent",
  recovery_email_verified: "Recovery email verified",
  recovery_totp_verified: "Recovery authenticator verified",
  recovery_totp_failed: "Recovery authenticator failed",
  app_protected: "Application protected",
  app_unprotected: "Application unprotected",
  app_rule_changed: "Application rule changed",
  app_launch_blocked: "Application launch blocked",
  app_access_denied: "Application access denied",
  app_unlocked: "Application unlocked",
  protection_started: "Protection started",
  protection_paused: "Protection paused",
  protection_resumed: "Protection resumed",
  lock_all: "Lock all executed",
  settings_changed: "Settings changed",
  profile_changed: "Profile changed",
  suspicious_activity: "Suspicious activity",
  intruder_captured: "Intruder photo captured",
  intruder_capture_failed: "Intruder capture skipped",
  cloud_sign_in: "Cloud account connected",
  cloud_sign_out: "Cloud account disconnected",
  session_revoked: "Session revoked",
  recovery_cancelled: "Recovery cancelled",
  recovery_completed: "Recovery completed",
  data_exported: "Activity log exported",
  agent_started: "Protection agent started",
  agent_restarted: "Protection watchdog restarted",
  app_unlocked_failed: "Application unlock failed",
};

export function eventLabel(eventType: string): string {
  return (
    EVENT_LABELS[eventType] ??
    eventType
      .split("_")
      .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
      .join(" ")
  );
}

export const EVENT_TYPE_OPTIONS = Object.keys(EVENT_LABELS);

export const APP_CATEGORIES = [
  "Browsers",
  "Communication",
  "Games",
  "Productivity",
  "Development",
  "Utilities",
  "Custom",
];

export function basename(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

export function methodLabel(method: string): string {
  switch (method) {
    case "password":
      return "Password";
    case "pin":
      return "PIN";
    case "hello":
    case "windows_hello":
      return "Windows Hello";
    default:
      return method;
  }
}
