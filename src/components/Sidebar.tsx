import * as React from "react";
import {
  AppWindow,
  Bell,
  Fingerprint,
  History,
  LayoutDashboard,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Shield,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Tooltip } from "./ui";

export type PageKey =
  | "dashboard"
  | "applications"
  | "protection"
  | "authentication"
  | "mfa"
  | "logs"
  | "notifications"
  | "settings";

export const NAV_ITEMS: { key: PageKey; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { key: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { key: "applications", label: "Applications", icon: AppWindow },
  { key: "protection", label: "Protection", icon: ShieldCheck },
  { key: "authentication", label: "Authentication", icon: Fingerprint },
  { key: "mfa", label: "Google MFA", icon: Shield },
  { key: "logs", label: "Activity Logs", icon: History },
  { key: "notifications", label: "Notifications", icon: Bell },
  { key: "settings", label: "Settings", icon: Settings },
];

export function LogoMark({ className }: { className?: string }) {
  const gradId = React.useId();
  return (
    <svg viewBox="0 0 32 32" className={cn("h-7 w-7", className)} fill="none" aria-hidden="true">
      <defs>
        <linearGradient id={gradId} x1="4" y1="2" x2="28" y2="30" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.92" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity="1" />
        </linearGradient>
      </defs>
      <path
        d="M16 2.4c.7 0 1.45.2 2.12.44l8.68 3c1.06.37 1.75 1.32 1.75 2.44v6.56c0 7-4.68 11.94-11.55 14.69-.64.26-1.36.26-2 0C8.13 26.78 3.45 21.84 3.45 14.84V8.28c0-1.12.69-2.07 1.75-2.44l8.68-3C14.55 2.6 15.3 2.4 16 2.4Z"
        fill={`url(#${gradId})`}
      />
      <path
        d="M16 3.5c.6 0 1.24.16 1.84.38l8.18 2.84c.74.26 1.23.92 1.23 1.7v6.42c0 6.3-4.22 10.8-10.45 13.33a1.9 1.9 0 0 1-1.6 0C8.97 25.64 4.75 21.14 4.75 14.84V8.42c0-.78.49-1.44 1.23-1.7l8.18-2.84c.6-.22 1.24-.38 1.84-.38Z"
        stroke="white"
        strokeOpacity="0.24"
        strokeWidth="0.9"
      />
      <path
        d="M12.55 14v-2.05a3.45 3.45 0 0 1 6.9 0V14"
        stroke="var(--accent-foreground)"
        strokeWidth="2.05"
        strokeLinecap="round"
      />
      <rect x="10.75" y="13.55" width="10.5" height="8.3" rx="2.1" fill="var(--accent-foreground)" />
      <circle cx="16" cy="16.9" r="1.15" fill="var(--accent)" />
      <rect x="15.35" y="17.3" width="1.3" height="2.4" rx="0.65" fill="var(--accent)" />
    </svg>
  );
}

export function Sidebar({
  page,
  onNavigate,
  collapsed,
  onToggleCollapse,
  unread,
  protectionPaused,
  agentRunning,
  cloud,
  smtpConfigured = true,
  mfaEnabled = true,
}: {
  page: PageKey;
  onNavigate: (page: PageKey) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  unread: number;
  protectionPaused: boolean;
  agentRunning: boolean;
  cloud?: { enabled: boolean; signedIn: boolean; online: boolean } | null;
  smtpConfigured?: boolean;
  mfaEnabled?: boolean;
}) {
  const statusLabel = !agentRunning ? "Agent offline" : protectionPaused ? "Paused" : "Active";
  const cloudOffline = !!cloud && cloud.enabled && cloud.signedIn && !cloud.online;
  return (
    <aside
      className={cn(
        "flex h-full shrink-0 flex-col border-r border-border bg-surface transition-[width] duration-150",
        collapsed ? "w-16" : "w-[232px]",
      )}
    >
      <div className={cn("flex items-center gap-2.5 px-4 h-14 shrink-0", collapsed && "justify-center px-0")}>
        <LogoMark />
        {!collapsed ? (
          <span className="text-[15px] font-semibold tracking-[0.08em] text-foreground">NEXLOCK</span>
        ) : null}
      </div>

      <nav className="flex-1 px-2.5 py-2 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = page === item.key;
          const button = (
            <button
              key={item.key}
              type="button"
              onClick={() => onNavigate(item.key)}
              aria-current={active ? "page" : undefined}
              className={cn(
                "relative flex w-full items-center gap-3 rounded-lg px-3 h-9 text-[13.5px] font-medium transition-colors",
                active
                  ? "bg-accent-soft text-accent"
                  : "text-muted-foreground hover:bg-surface-muted hover:text-foreground",
                collapsed && "justify-center px-0",
              )}
            >
              {active ? (
                <span className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-full bg-accent" />
              ) : null}
              <Icon className="h-[18px] w-[18px] shrink-0" />
              {!collapsed ? <span className="truncate">{item.label}</span> : null}
              {item.key === "notifications" && unread > 0 ? (
                <span
                  className={cn(
                    "ml-auto inline-flex min-w-[18px] items-center justify-center rounded-full bg-accent px-1.5 text-[10.5px] font-semibold leading-[18px] text-accent-foreground",
                    collapsed && "absolute right-1 top-1 ml-0 min-w-[15px] px-1 leading-[15px] text-[9.5px]",
                  )}
                >
                  {unread > 99 ? "99+" : unread}
                </span>
              ) : null}
              {item.key === "settings" && !smtpConfigured ? (
                <span
                  title="SMTP email alerts not configured"
                  className={cn(
                    "ml-auto h-2 w-2 shrink-0 rounded-full bg-warning",
                    collapsed && "absolute right-1.5 top-1.5 ml-0",
                  )}
                />
              ) : null}
              {item.key === "mfa" && !mfaEnabled ? (
                <span
                  title="Google Authenticator MFA not enabled"
                  className={cn(
                    "ml-auto h-2 w-2 shrink-0 rounded-full bg-warning",
                    collapsed && "absolute right-1.5 top-1.5 ml-0",
                  )}
                />
              ) : null}
            </button>
          );
          return collapsed ? (
            <Tooltip key={item.key} content={item.label}>
              {button}
            </Tooltip>
          ) : (
            button
          );
        })}
      </nav>

      {cloudOffline ? (
        <div className="px-2.5 pb-2">
          {collapsed ? (
            <Tooltip content="Cloud offline - local changes are queued and will sync later.">
              <button
                type="button"
                onClick={() => onNavigate("settings")}
                aria-label="Cloud offline - changes queued"
                className="mx-auto flex h-8 w-8 items-center justify-center rounded-lg text-warning hover:bg-surface-muted"
              >
                <WifiOff className="h-4 w-4" />
              </button>
            </Tooltip>
          ) : (
            <button
              type="button"
              onClick={() => onNavigate("settings")}
              className="flex w-full items-center gap-2 rounded-lg border border-warning/30 bg-warning/10 px-2.5 py-1.5 text-left text-[11.5px] font-medium text-warning hover:bg-warning/15"
            >
              <WifiOff className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">Cloud offline - changes queued</span>
            </button>
          )}
        </div>
      ) : null}

      <div className="px-2.5 pb-2">
        <button
          type="button"
          onClick={() => onNavigate("protection")}
          className={cn(
            "flex w-full items-center gap-2 rounded-lg border border-border px-2.5 py-2 text-left text-[12px] transition-colors hover:bg-surface-muted",
            collapsed && "justify-center px-0",
          )}
        >
          <span
            className={cn(
              "h-2 w-2 shrink-0 rounded-full",
              !agentRunning ? "bg-muted-foreground" : protectionPaused ? "bg-warning" : "bg-success",
            )}
          />
          {!collapsed ? (
            <span className="truncate font-medium text-foreground">Protection: {statusLabel}</span>
          ) : null}
        </button>
      </div>

      <div className="px-2.5 pb-3">
        <button
          type="button"
          onClick={onToggleCollapse}
          className={cn(
            "flex w-full items-center gap-2.5 rounded-lg px-3 h-9 text-[12.5px] text-muted-foreground hover:bg-surface-muted hover:text-foreground",
            collapsed && "justify-center px-0",
          )}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? (
            <PanelLeftOpen className="h-[18px] w-[18px]" />
          ) : (
            <>
              <PanelLeftClose className="h-[18px] w-[18px]" />
              <span>Collapse</span>
            </>
          )}
        </button>
      </div>
    </aside>
  );
}
