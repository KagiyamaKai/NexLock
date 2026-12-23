import * as React from "react";
import {
  AppWindow,
  Check,
  Coffee,
  Fingerprint,
  Github,
  History,
  Lock,
  ScanFace,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { BootstrapState, DashboardSummary, SecurityEvent } from "@/lib/types";
import { cn, eventLabel, formatDateTime, relativeTime } from "@/lib/utils";
import type { PageKey } from "@/components/Sidebar";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  ConfirmDialog,
  PageSpinner,
  PageHeader,
  StatusTile,
} from "@/components/ui";

export function SeverityIcon({ severity, className }: { severity: string; className?: string }) {
  if (severity === "critical") return <ShieldAlert className={cn("h-4 w-4 text-danger", className)} />;
  if (severity === "warning") return <TriangleAlert className={cn("h-4 w-4 text-warning", className)} />;
  return <ShieldCheck className={cn("h-4 w-4 text-muted-foreground", className)} />;
}

export function Dashboard({
  bootstrap,
  navigate,
}: {
  bootstrap: BootstrapState;
  navigate: (page: PageKey, section?: string) => void;
}) {
  const [summary, setSummary] = React.useState<DashboardSummary | null>(null);
  const [guardRunning, setGuardRunning] = React.useState(false);
  const [intruderEnabled, setIntruderEnabled] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [confirmLock, setConfirmLock] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [s, ag, st] = await Promise.all([
        api.dashboard(),
        api.agentStatus().catch(() => null),
        api.getSettings().catch(() => null),
      ]);
      setSummary(s);
      if (ag) setGuardRunning(ag.guardServiceRunning);
      if (st) setIntruderEnabled(st.intruderCaptureEnabled);
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [load]);

  if (!summary && !error) {
    return (
      <div>
        <PageHeader title="Dashboard" description="Protection status at a glance" />
        <PageSpinner />
      </div>
    );
  }

  const locked = summary?.agentRunning && !summary.agentPaused && (summary.enabledApps > 0 || summary.totalApps > 0);
  const status = !summary?.agentRunning
    ? {
        icon: <ShieldAlert className="h-5 w-5" />,
        title: "Authentication Required",
        text: "The protection agent is not running. Start it from Protection to enforce application locks.",
        tone: "warning" as const,
      }
    : summary.agentPaused
      ? {
          icon: <ShieldAlert className="h-5 w-5" />,
          title: "Protection Paused",
          text: "Protected applications can currently be opened without authentication.",
          tone: "warning" as const,
        }
      : summary.totalApps === 0
        ? {
            icon: <Shield className="h-5 w-5" />,
            title: "No Applications Protected",
            text: "Add applications to protect them behind your master password, PIN, or Windows Hello.",
            tone: "accent" as const,
          }
        : summary.emailVerified
          ? {
              icon: <ShieldCheck className="h-5 w-5" />,
              title: "Protection Active",
              text: `${summary.enabledApps} of ${summary.totalApps} application(s) are protected. ${
                summary.agentElevated ? "Agent is running elevated." : "Agent is running in standard user mode."
              }`,
              tone: "success" as const,
            }
          : {
              icon: <ShieldAlert className="h-5 w-5" />,
              title: "Security Warning",
              text: "Your email address is not verified. Verify it to enable account recovery.",
              tone: "danger" as const,
            };

  const methods = summary?.authMethods ?? [];
  const methodText =
    methods.length === 0
      ? "None"
      : methods
          .map((m) => (m === "windows_hello" ? "Hello" : m === "password" ? "Password" : m === "pin" ? "PIN" : m))
          .join(" + ");

  const toneClasses: Record<string, string> = {
    success: "bg-success/10 text-success",
    warning: "bg-warning/10 text-warning",
    danger: "bg-danger/10 text-danger",
    accent: "bg-accent-soft text-accent",
  };

  return (
    <div>
      <PageHeader
        title="Dashboard"
        description={`Signed in as ${summary?.email ?? bootstrap.email ?? ""} - profile: ${summary?.activeProfileName ?? "Default"}`}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void api.openGithubUrl().catch((e) => toast.error(errorMessage(e)))}
              title="View NEXLOCK on GitHub"
            >
              <Github className="h-3.5 w-3.5" /> GitHub
            </Button>
            <Button
              variant="secondary"
              size="sm"
              className="border-accent/35 text-accent hover:bg-accent-soft"
              onClick={() => void api.openSupportUrl().catch((e) => toast.error(errorMessage(e)))}
              title="Support NEXLOCK development on Ko-fi"
            >
              <Coffee className="h-3.5 w-3.5" /> Support on Ko-fi
            </Button>
          </>
        }
      />
      {error ? <Alert className="mb-4">{error}</Alert> : null}

      {summary ? (() => {
        const checks: {
          key: string;
          label: string;
          done: boolean;
          action?: () => void;
          actionLabel?: string;
        }[] = [
          { key: "password", label: "Master password", done: true },
          {
            key: "smtp",
            label: "SMTP configured",
            done: summary.emailConfigured,
            action: () => navigate("settings", "sec-email"),
            actionLabel: "Set up",
          },
          {
            key: "verified",
            label: "Email verified",
            done: summary.emailVerified,
            action: () => navigate("authentication"),
            actionLabel: "Verify",
          },
          {
            key: "mfa",
            label: "Google MFA",
            done: summary.mfaEnabled,
            action: () => navigate("mfa"),
            actionLabel: "Enable",
          },
          {
            key: "guard",
            label: "Guard Service",
            done: guardRunning,
            action: () => navigate("protection"),
            actionLabel: "Fix",
          },
          {
            key: "intruder",
            label: "Intruder photo alert",
            done: intruderEnabled,
            action: () => navigate("settings", "sec-security"),
            actionLabel: "Enable",
          },
        ];
        const doneCount = checks.filter((c) => c.done).length;
        const score = Math.round((doneCount / checks.length) * 100);
        if (score >= 100) return null;
        return (
          <Card className="mb-5 p-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-[13.5px] font-semibold text-foreground">Security checklist</span>
                  <Badge variant={score >= 80 ? "success" : score >= 50 ? "warning" : "danger"}>{score}%</Badge>
                </div>
                <p className="mt-0.5 text-[12px] text-muted-foreground">
                  {doneCount} of {checks.length} protections active. Set up SMTP and MFA first for recovery and
                  intruder photo alerts.
                </p>
              </div>
              <div className="h-2 w-full sm:w-44 overflow-hidden rounded-full bg-surface-muted border border-border">
                <div
                  className={cn(
                    "h-full transition-all duration-300",
                    score >= 80 ? "bg-success" : score >= 50 ? "bg-warning" : "bg-danger",
                  )}
                  style={{ width: `${score}%` }}
                />
              </div>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {checks.map((item) => (
                <div
                  key={item.key}
                  className={cn(
                    "flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-[12.5px]",
                    item.done ? "border-border bg-surface-muted/60 text-muted-foreground" : "border-border bg-surface",
                  )}
                >
                  <span className="flex items-center gap-1.5 min-w-0">
                    {item.done ? (
                      <Check className="h-3.5 w-3.5 shrink-0 text-success" />
                    ) : (
                      <TriangleAlert className="h-3.5 w-3.5 shrink-0 text-warning" />
                    )}
                    <span className={cn("truncate", !item.done && "font-medium text-foreground")}>{item.label}</span>
                  </span>
                  {!item.done && item.action ? (
                    <button
                      type="button"
                      onClick={item.action}
                      className="shrink-0 text-[12px] font-medium text-accent hover:underline"
                    >
                      {item.actionLabel}
                    </button>
                  ) : null}
                </div>
              ))}
            </div>
          </Card>
        );
      })() : null}

      {summary ? (
        <>
          <Card className="p-5 mb-5">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3.5 min-w-0">
                <div className={cn("flex h-11 w-11 shrink-0 items-center justify-center rounded-xl", toneClasses[status.tone])}>
                  {status.icon}
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h2 className="text-[16px] font-semibold text-foreground">{status.title}</h2>
                    {locked ? <Badge variant="success">Active</Badge> : null}
                  </div>
                  <p className="mt-0.5 text-[13px] text-muted-foreground">{status.text}</p>
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Button variant="secondary" onClick={() => navigate("protection")}>
                  Open Protection
                </Button>
                <Button variant="primary" onClick={() => setConfirmLock(true)} disabled={!summary.agentRunning}>
                  <Lock className="h-4 w-4" /> Lock All Applications
                </Button>
              </div>
            </div>
          </Card>

          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3 mb-5">
            <StatusTile
              icon={<ShieldCheck className="h-4 w-4" />}
              label="Protected applications"
              value={summary.protectedCount}
              sub={`${summary.enabledApps} enabled in ${summary.activeProfileName}`}
              tone="success"
            />
            <StatusTile
              icon={<AppWindow className="h-4 w-4" />}
              label="Unprotected applications"
              value={summary.unprotectedCount}
              sub="Discovered but not protected"
            />
            <StatusTile
              icon={<Fingerprint className="h-4 w-4" />}
              label="Authentication methods"
              value={methodText}
              sub={summary.mfaRequiredForUnlock ? "MFA required for app unlock" : "Primary method required on unlock"}
              tone="accent"
            />
            <StatusTile
              icon={<Shield className="h-4 w-4" />}
              label="Google MFA"
              value={summary.mfaEnabled ? "Enabled" : "Not set up"}
              sub={summary.mfaEnabled ? "TOTP codes active" : "Add Google Authenticator"}
              tone={summary.mfaEnabled ? "success" : "neutral"}
            />
            <StatusTile
              icon={<ScanFace className="h-4 w-4" />}
              label="Windows Hello"
              value={
                summary.helloEnabled
                  ? "Enabled"
                  : summary.helloAvailable
                    ? "Available"
                    : "Not available"
              }
              sub={
                summary.helloEnabled
                  ? "Ready to verify"
                  : summary.helloAvailable
                    ? "Can be enabled in Authentication"
                    : "Set up Windows Hello in Windows Settings"
              }
              tone={summary.helloEnabled ? "success" : "neutral"}
            />
            <StatusTile
              icon={<History className="h-4 w-4" />}
              label="Last security activity"
              value={summary.lastEvent ? relativeTime(summary.lastEvent.createdAt) : "No activity"}
              sub={summary.lastEvent ? eventLabel(summary.lastEvent.eventType) : "Events will appear here"}
            />
          </div>

          <Card>
            <CardHeader
              title="Recent security events"
              description="Latest activity recorded on this computer"
              action={
                <Button variant="ghost" size="sm" onClick={() => navigate("logs")}>
                  View all
                </Button>
              }
            />
            <CardContent>
              {summary.recentEvents.length === 0 ? (
                <div className="py-6 text-center text-[13px] text-muted-foreground">No security events yet.</div>
              ) : (
                <div className="divide-y divide-border">
                  {summary.recentEvents.map((ev: SecurityEvent) => (
                    <div key={ev.id} className="flex items-start gap-3 py-2.5 first:pt-0 last:pb-0">
                      <div className="mt-0.5">
                        <SeverityIcon severity={ev.severity} />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="text-[13.5px] font-medium text-foreground">{eventLabel(ev.eventType)}</div>
                        <div className="text-[12.5px] text-muted-foreground break-words">{ev.description}</div>
                      </div>
                      <div
                        className="shrink-0 text-[12px] text-muted-foreground"
                        title={formatDateTime(ev.createdAt)}
                      >
                        {relativeTime(ev.createdAt)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <ConfirmDialog
            open={confirmLock}
            onOpenChange={setConfirmLock}
            title="Lock all protected applications?"
            description="Every running protected application is closed immediately and all unlocks are cleared. Users will need to authenticate again to reopen them."
            confirmLabel="Lock all"
            destructive
            onConfirm={async () => {
              try {
                await api.lockAll();
                toast.success("All protected applications were locked.");
                void load();
              } catch (e) {
                toast.error(errorMessage(e));
                throw e;
              }
            }}
          />
        </>
      ) : null}
    </div>
  );
}
