import * as React from "react";
import {
  Bell,
  BellRing,
  CheckCheck,
  Mail,
  RefreshCw,
  Send,
  ShieldAlert,
  TriangleAlert,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { EmailNotificationRow, InAppNotification, NotificationPrefs } from "@/lib/types";
import { cn, formatDateTime, relativeTime } from "@/lib/utils";
import { SeverityIcon } from "./Dashboard";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  EmptyState,
  PageHeader,
  PageSpinner,
  SettingRow,
  Switch,
} from "@/components/ui";

export function Notifications({ onUnreadChange }: { onUnreadChange?: (unread: number) => void }) {
  const [items, setItems] = React.useState<InAppNotification[] | null>(null);
  const [emailRows, setEmailRows] = React.useState<EmailNotificationRow[] | null>(null);
  const [prefs, setPrefs] = React.useState<NotificationPrefs | null>(null);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [savingPref, setSavingPref] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      const [n, e, p] = await Promise.all([
        api.listNotifications(200),
        api.emailLog(100),
        api.getNotificationPrefs(),
      ]);
      setItems(n);
      setEmailRows(e);
      setPrefs(p);
      setLoadError(null);
      onUnreadChange?.(n.filter((x) => !x.read).length);
    } catch (e) {
      setLoadError(errorMessage(e));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const unread = (items ?? []).filter((n) => !n.read).length;

  const markAllRead = async () => {
    setBusy(true);
    try {
      await api.markNotificationsRead();
      setItems((prev) => (prev ?? []).map((n) => ({ ...n, read: true })));
      onUnreadChange?.(0);
      toast.success("All notifications marked as read.");
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const togglePref = async (key: keyof NotificationPrefs, value: boolean) => {
    if (!prefs) return;
    const next: NotificationPrefs = { ...prefs, [key]: value };
    setPrefs(next);
    setSavingPref(key);
    try {
      const saved = await api.saveNotificationPrefs(next);
      setPrefs(saved);
    } catch (e) {
      setPrefs(prefs);
      toast.error(errorMessage(e));
    } finally {
      setSavingPref(null);
    }
  };

  if (!items && !loadError) {
    return (
      <div>
        <PageHeader title="Notifications" description="Security alerts, email delivery, and notification preferences" />
        <PageSpinner />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="Notifications"
        description="Security alerts, email delivery history, and notification preferences"
        actions={
          <>
            <Button variant="ghost" size="icon" aria-label="Refresh notifications" onClick={() => void load()}>
              <RefreshCw className="h-4 w-4" />
            </Button>
            <Button variant="secondary" loading={busy} disabled={unread === 0} onClick={markAllRead}>
              <CheckCheck className="h-4 w-4" /> Mark all read
            </Button>
          </>
        }
      />

      {loadError ? <Alert className="mb-4">{loadError}</Alert> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* In-app notifications */}
        <Card className="xl:col-span-2">
          <CardHeader
            icon={<BellRing className="h-[18px] w-[18px]" />}
            title="In-app notifications"
            description="Alerts recorded on this computer"
            action={
              unread > 0 ? (
                <Badge variant="accent">{unread} unread</Badge>
              ) : (
                <Badge variant="neutral">All read</Badge>
              )
            }
          />
          <CardContent>
            {!items || items.length === 0 ? (
              <EmptyState
                icon={<Bell className="h-5 w-5" />}
                title="No notifications yet"
                description="Security alerts such as failed unlock attempts, lockouts, new sign-ins, and recovery activity will appear here. Everything is stored locally."
              />
            ) : (
              <div className="divide-y divide-border">
                {items.map((n) => (
                  <div
                    key={n.id}
                    className={cn(
                      "flex items-start gap-3 py-3 first:pt-0 last:pb-0",
                      !n.read && "bg-accent-soft/40 -mx-2 px-2 rounded-lg",
                    )}
                  >
                    <span
                      className={cn(
                        "mt-1.5 h-2 w-2 shrink-0 rounded-full",
                        n.read ? "bg-transparent" : "bg-accent",
                      )}
                      aria-label={n.read ? "Read" : "Unread"}
                    />
                    <div className="mt-0.5 shrink-0">
                      <SeverityIcon severity={n.severity} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium text-foreground">{n.title}</span>
                        {!n.read ? <Badge variant="accent">New</Badge> : null}
                      </div>
                      <div className="mt-0.5 text-[12.5px] text-muted-foreground break-words">{n.description}</div>
                    </div>
                    <div
                      className="shrink-0 whitespace-nowrap text-[12px] text-muted-foreground"
                      title={formatDateTime(n.createdAt)}
                    >
                      {relativeTime(n.createdAt)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Preferences */}
        <Card>
          <CardHeader
            icon={<ShieldAlert className="h-[18px] w-[18px]" />}
            title="Preferences"
            description="Choose which events notify you and how"
          />
          <CardContent>
            {!prefs ? (
              <div className="text-[13px] text-muted-foreground">Loading preferences...</div>
            ) : (
              <>
                <div className="mb-1 text-[11.5px] font-medium uppercase tracking-wide text-muted-foreground">
                  Notify me about
                </div>
                <SettingRow title="Authentication alerts" description="Successful unlocks and failed attempts.">
                  <Switch
                    checked={prefs.authAlerts}
                    disabled={savingPref === "authAlerts"}
                    onCheckedChange={(v) => togglePref("authAlerts", v)}
                    aria-label="Authentication alerts"
                  />
                </SettingRow>
                <SettingRow title="Suspicious activity" description="Repeated failures, lockouts, and blocked apps.">
                  <Switch
                    checked={prefs.suspiciousActivity}
                    disabled={savingPref === "suspiciousActivity"}
                    onCheckedChange={(v) => togglePref("suspiciousActivity", v)}
                    aria-label="Suspicious activity alerts"
                  />
                </SettingRow>
                <SettingRow title="Recovery notifications" description="Password recovery and email change activity.">
                  <Switch
                    checked={prefs.recoveryNotifications}
                    disabled={savingPref === "recoveryNotifications"}
                    onCheckedChange={(v) => togglePref("recoveryNotifications", v)}
                    aria-label="Recovery notifications"
                  />
                </SettingRow>
                <SettingRow title="Protection alerts" description="Protection paused or resumed, rules changed.">
                  <Switch
                    checked={prefs.protectionAlerts}
                    disabled={savingPref === "protectionAlerts"}
                    onCheckedChange={(v) => togglePref("protectionAlerts", v)}
                    aria-label="Protection alerts"
                  />
                </SettingRow>

                <div className="mt-5 mb-1 text-[11.5px] font-medium uppercase tracking-wide text-muted-foreground">
                  Delivery channels
                </div>
                <SettingRow title="In-app notifications" description="Show alerts in the Notifications page.">
                  <Switch
                    checked={prefs.inAppEnabled}
                    disabled={savingPref === "inAppEnabled"}
                    onCheckedChange={(v) => togglePref("inAppEnabled", v)}
                    aria-label="In-app notifications"
                  />
                </SettingRow>
                <SettingRow
                  title="Email notifications"
                  description="Send alerts to your registered email address. Requires SMTP to be configured."
                >
                  <Switch
                    checked={prefs.emailEnabled}
                    disabled={savingPref === "emailEnabled"}
                    onCheckedChange={(v) => togglePref("emailEnabled", v)}
                    aria-label="Email notifications"
                  />
                </SettingRow>
                <div className="mt-3 flex items-center gap-2 text-[12px] text-muted-foreground">
                  <Mail className="h-3.5 w-3.5 shrink-0" />
                  Email delivery is optional. NEXLOCK works fully offline without it.
                </div>
              </>
            )}
          </CardContent>
        </Card>

        {/* Email delivery log */}
        <Card className="xl:col-span-3">
          <CardHeader
            icon={<Send className="h-[18px] w-[18px]" />}
            title="Email delivery log"
            description="Every email NEXLOCK attempted to send from this computer"
            action={
              emailRows ? <Badge variant="neutral">{emailRows.length} record(s)</Badge> : undefined
            }
          />
          <CardContent>
            {!emailRows || emailRows.length === 0 ? (
              <EmptyState
                icon={<Mail className="h-5 w-5" />}
                title="No emails sent yet"
                description="Verification codes, password recovery messages, and security alerts sent through your SMTP server are logged here. Message contents and codes are never stored."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-border text-[11.5px] uppercase tracking-wide text-muted-foreground">
                      <th className="px-2 py-2 font-medium">Time</th>
                      <th className="px-2 py-2 font-medium">Type</th>
                      <th className="px-2 py-2 font-medium">Recipient</th>
                      <th className="px-2 py-2 font-medium">Subject</th>
                      <th className="px-2 py-2 font-medium">Status</th>
                      <th className="px-2 py-2 font-medium">Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {emailRows.map((row) => (
                      <tr key={row.id} className="border-b border-border text-[13px] align-top last:border-b-0">
                        <td className="whitespace-nowrap px-2 py-2.5 text-[12.5px] text-muted-foreground">
                          {formatDateTime(row.createdAt)}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2.5 text-foreground">
                          {row.notificationType
                            .split("_")
                            .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
                            .join(" ")}
                        </td>
                        <td className="px-2 py-2.5 text-muted-foreground break-all">{row.recipientEmail}</td>
                        <td className="px-2 py-2.5 text-muted-foreground">{row.subject}</td>
                        <td className="whitespace-nowrap px-2 py-2.5">
                          {row.deliveryStatus === "sent" || row.deliveryStatus === "delivered" ? (
                            <Badge variant="success">Sent</Badge>
                          ) : row.deliveryStatus === "failed" ? (
                            <Badge variant="danger">Failed</Badge>
                          ) : (
                            <Badge variant="neutral">{row.deliveryStatus}</Badge>
                          )}
                        </td>
                        <td className="max-w-[280px] px-2 py-2.5 text-[12px] text-danger break-words">
                          {row.error ? (
                            <span className="inline-flex items-start gap-1">
                              <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                              {row.error}
                            </span>
                          ) : (
                            <span className="text-muted-foreground/50">-</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
