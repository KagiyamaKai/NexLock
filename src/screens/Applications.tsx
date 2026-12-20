import * as React from "react";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AppWindow,
  Check,
  Lock,
  LockOpen,
  MoreHorizontal,
  Plus,
  Radar,
  Search,
  Settings2,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { AddAppInput, AppRule, DiscoveredApp, Profile, ProtectedApp, RuleInput } from "@/lib/types";
import { useReauth } from "@/lib/useReauth";
import { APP_CATEGORIES, cn, formatDateTime } from "@/lib/utils";
import { AppIcon } from "@/components/AppIcon";
import {
  Alert,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Field,
  Input,
  PageHeader,
  PageSpinner,
  Select,
  Switch,
  Textarea,
  Tooltip,
} from "@/components/ui";

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

interface ScheduleState {
  enabled: boolean;
  days: number[];
  windows: { start: string; end: string }[];
}

function parseSchedule(raw: string | null | undefined): ScheduleState {
  if (!raw) return { enabled: false, days: [1, 2, 3, 4, 5], windows: [{ start: "09:00", end: "17:00" }] };
  try {
    const obj = JSON.parse(raw) as { days?: number[]; windows?: [string, string][] };
    return {
      enabled: true,
      days: Array.isArray(obj.days) ? obj.days : [0, 1, 2, 3, 4, 5, 6],
      windows: Array.isArray(obj.windows)
        ? obj.windows.map((w) => ({ start: w[0] ?? "09:00", end: w[1] ?? "17:00" }))
        : [{ start: "09:00", end: "17:00" }],
    };
  } catch {
    return { enabled: false, days: [1, 2, 3, 4, 5], windows: [{ start: "09:00", end: "17:00" }] };
  }
}

function serializeSchedule(s: ScheduleState): string | null {
  if (!s.enabled) return null;
  return JSON.stringify({
    days: [...s.days].sort((a, b) => a - b),
    windows: s.windows.map((w) => [w.start, w.end]),
  });
}

export function Applications({
  bootstrap,
  refreshBootstrap,
}: {
  bootstrap: { mfaEnabled: boolean; pinEnabled: boolean; helloEnabled: boolean; helloAvailable: boolean };
  refreshBootstrap: () => Promise<void>;
}) {
  const reauth = useReauth({
    mfaEnabled: bootstrap.mfaEnabled,
    pinEnabled: bootstrap.pinEnabled,
    helloEnabled: bootstrap.helloEnabled,
    helloAvailable: bootstrap.helloAvailable,
  });

  const [apps, setApps] = React.useState<ProtectedApp[] | null>(null);
  const [profiles, setProfiles] = React.useState<Profile[]>([]);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [search, setSearch] = React.useState("");
  const [category, setCategory] = React.useState("All");
  const [status, setStatus] = React.useState("All");
  const [adding, setAdding] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [list, profs] = await Promise.all([api.listApps(), api.listProfiles()]);
      setApps(list);
      setProfiles(profs);
      setLoadError(null);
    } catch (e) {
      setLoadError(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => {
      void api
        .listApps()
        .then((l) => setApps(l))
        .catch(() => undefined);
    }, 5000);
    return () => clearInterval(t);
  }, [load]);

  const activeProfile = profiles.find((p) => p.active);

  const filtered = (apps ?? []).filter((a) => {
    const q = search.trim().toLowerCase();
    if (q) {
      const hay = `${a.name} ${a.publisher ?? ""} ${a.exePath} ${a.exeName}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (category !== "All" && a.category !== category) return false;
    if (status === "Protected" && !a.enabled) return false;
    if (status === "Unprotected" && a.enabled) return false;
    if (status === "Disabled" && a.enabled) return false;
    return true;
  });

  // ---- Add app (native file dialog) ----
  const addApp = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        title: "Choose an application to protect",
        filters: [{ name: "Applications", extensions: ["exe"] }],
      });
      if (!selected || Array.isArray(selected)) return;
      setAdding(true);
      const app = await api.addApp({ exePath: selected, source: "manual" });
      toast.success(`${app.name} is now protected.`);
      await load();
    } catch (e) {
      const msg = errorMessage(e);
      if (!/cancel/i.test(msg)) toast.error(msg);
    } finally {
      setAdding(false);
    }
  };

  // ---- Toggle enabled ----
  const toggleEnabled = (app: ProtectedApp) => {
    reauth.require({
      title: app.enabled ? `Disable protection for ${app.name}?` : `Enable protection for ${app.name}?`,
      description: app.enabled
        ? "The application can be opened without authentication while protection is disabled."
        : "The application will require authentication the next time it is launched.",
      confirmLabel: app.enabled ? "Disable" : "Enable",
      run: async (r) => {
        try {
          await api.setAppEnabled(app.id, !app.enabled, r);
          toast.success(app.enabled ? `${app.name} protection disabled.` : `${app.name} is now protected.`);
          await load();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  // ---- Remove ----
  const [removing, setRemoving] = React.useState<ProtectedApp | null>(null);

  // ---- Details / rules ----
  const [detailsApp, setDetailsApp] = React.useState<ProtectedApp | null>(null);

  // ---- Scan dialog ----
  const [scanOpen, setScanOpen] = React.useState(false);

  return (
    <div>
      <PageHeader
        title="Applications"
        description="Choose which applications require authentication to open"
        actions={
          <>
            <Button variant="secondary" onClick={() => setScanOpen(true)}>
              <Radar className="h-4 w-4" /> Scan installed apps
            </Button>
            <Button variant="primary" loading={adding} onClick={addApp}>
              <Plus className="h-4 w-4" /> Add app...
            </Button>
          </>
        }
      />

      {loadError ? <Alert className="mb-4">{loadError}</Alert> : null}

      <Card>
        <div className="flex flex-col gap-2.5 border-b border-border p-3.5 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search by name, publisher, or path"
              className="pl-8"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Select value={category} onChange={(e) => setCategory(e.target.value)} className="sm:w-[160px]">
            <option value="All">All categories</option>
            {APP_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </Select>
          <Select value={status} onChange={(e) => setStatus(e.target.value)} className="sm:w-[160px]">
            <option value="All">All statuses</option>
            <option value="Protected">Protected</option>
            <option value="Unprotected">Unprotected</option>
            <option value="Disabled">Disabled</option>
          </Select>
        </div>

        {apps === null ? (
          <PageSpinner />
        ) : apps.length === 0 ? (
          <EmptyState
            icon={<AppWindow className="h-5 w-5" />}
            title="No protected applications yet"
            description="Add an application executable or scan the applications installed on this computer. Protected applications are closed and require authentication when someone tries to open them."
            action={
              <>
                <Button variant="secondary" onClick={() => setScanOpen(true)}>
                  <Radar className="h-4 w-4" /> Scan installed apps
                </Button>
                <Button variant="primary" loading={adding} onClick={addApp}>
                  <Plus className="h-4 w-4" /> Add app...
                </Button>
              </>
            }
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={<Search className="h-5 w-5" />}
            title="No applications match"
            description="Try a different search term or clear the filters."
          />
        ) : (
          <div className="divide-y divide-border">
            {filtered.map((app) => (
              <div key={app.id} className="flex items-center gap-3 px-4 py-3 hover:bg-surface-muted/60">
                <AppIcon appId={app.id} iconPath={app.iconPath} size={32} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-[13.5px] font-medium text-foreground">{app.name}</span>
                    {app.running ? <Badge variant="accent">Running</Badge> : null}
                  </div>
                  <div className="truncate text-[12px] text-muted-foreground">
                    {app.publisher ?? app.exeName}
                  </div>
                  <Tooltip content={app.exePath}>
                    <div className="truncate font-mono text-[11.5px] text-muted-foreground/80 max-w-full cursor-default">
                      {app.exePath}
                    </div>
                  </Tooltip>
                </div>
                <Badge variant="neutral" className="hidden md:inline-flex">
                  {app.category}
                </Badge>
                {!app.enabled ? (
                  <Badge variant="neutral">Disabled</Badge>
                ) : app.isLocked ? (
                  <Badge variant="success">
                    <Lock className="h-3 w-3" /> Locked
                  </Badge>
                ) : (
                  <Badge variant="warning">
                    <LockOpen className="h-3 w-3" /> Unlocked
                  </Badge>
                )}
                <Tooltip content={app.enabled ? "Protection enabled" : "Protection disabled"}>
                  <span>
                    <Switch
                      checked={app.enabled}
                      onCheckedChange={() => toggleEnabled(app)}
                      aria-label={`Toggle protection for ${app.name}`}
                    />
                  </span>
                </Tooltip>
                <DropdownMenu.Root>
                  <DropdownMenu.Trigger asChild>
                    <Button variant="ghost" size="icon" aria-label={`Actions for ${app.name}`}>
                      <MoreHorizontal className="h-4 w-4" />
                    </Button>
                  </DropdownMenu.Trigger>
                  <DropdownMenu.Portal>
                    <DropdownMenu.Content
                      align="end"
                      sideOffset={4}
                      className="z-50 min-w-[190px] rounded-lg border border-border bg-surface p-1 shadow-sm animate-in"
                    >
                      <DropdownMenu.Item
                        onSelect={() => setDetailsApp(app)}
                        className="flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-[13px] outline-none hover:bg-surface-muted focus:bg-surface-muted"
                      >
                        <Settings2 className="h-4 w-4 text-muted-foreground" /> Details and rules
                      </DropdownMenu.Item>
                      <DropdownMenu.Item
                        onSelect={() => toggleEnabled(app)}
                        className="flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-[13px] outline-none hover:bg-surface-muted focus:bg-surface-muted"
                      >
                        {app.enabled ? (
                          <>
                            <LockOpen className="h-4 w-4 text-muted-foreground" /> Disable protection
                          </>
                        ) : (
                          <>
                            <Lock className="h-4 w-4 text-muted-foreground" /> Enable protection
                          </>
                        )}
                      </DropdownMenu.Item>
                      <DropdownMenu.Separator className="my-1 h-px bg-border" />
                      <DropdownMenu.Item
                        onSelect={() => setRemoving(app)}
                        className="flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-[13px] text-danger outline-none hover:bg-danger/10 focus:bg-danger/10"
                      >
                        <Trash2 className="h-4 w-4" /> Remove from protection
                      </DropdownMenu.Item>
                    </DropdownMenu.Content>
                  </DropdownMenu.Portal>
                </DropdownMenu.Root>
              </div>
            ))}
          </div>
        )}
      </Card>

      {detailsApp ? (
        <AppDetailsDialog
          app={detailsApp}
          profileId={activeProfile?.id ?? 1}
          profileName={activeProfile?.name ?? "Default"}
          mfaEnabled={bootstrap.mfaEnabled}
          pinEnabled={bootstrap.pinEnabled}
          helloEnabled={bootstrap.helloEnabled}
          helloAvailable={bootstrap.helloAvailable}
          onClose={() => setDetailsApp(null)}
          onSaved={async () => {
            await load();
          }}
        />
      ) : null}

      {scanOpen ? (
        <ScanDialog
          existingPaths={new Set((apps ?? []).map((a) => a.exePath.toLowerCase()))}
          onClose={() => setScanOpen(false)}
          onAdded={async () => {
            await load();
            await refreshBootstrap();
          }}
        />
      ) : null}

      {removing ? (
        <ReauthWrapper
          reauth={reauth}
          app={removing}
          onClose={() => setRemoving(null)}
          onRemoved={async () => {
            await load();
          }}
        />
      ) : null}

      {reauth.dialog}
    </div>
  );
}

// Wrapper that opens the reauth dialog for removal when mounted.
function ReauthWrapper({
  reauth,
  app,
  onClose,
  onRemoved,
}: {
  reauth: ReturnType<typeof useReauth>;
  app: ProtectedApp;
  onClose: () => void;
  onRemoved: () => Promise<void>;
}) {
  React.useEffect(() => {
    reauth.require({
      title: `Remove ${app.name} from protection?`,
      description: "The application stays installed, but NEXLOCK will no longer lock it or ask for authentication.",
      confirmLabel: "Remove",
      run: async (r) => {
        try {
          await api.removeApp(app.id, r);
          toast.success(`${app.name} was removed from protection.`);
          onClose();
          await onRemoved();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [app.id]);
  return null;
}

// ---------------------------------------------------------------------------
// App details & rules dialog
// ---------------------------------------------------------------------------

function AppDetailsDialog({
  app,
  profileId,
  profileName,
  mfaEnabled,
  pinEnabled,
  helloEnabled,
  helloAvailable,
  onClose,
  onSaved,
}: {
  app: ProtectedApp;
  profileId: number;
  profileName: string;
  mfaEnabled: boolean;
  pinEnabled: boolean;
  helloEnabled: boolean;
  helloAvailable: boolean;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const reauth = useReauth({ mfaEnabled, pinEnabled, helloEnabled, helloAvailable });
  const [name, setName] = React.useState(app.name);
  const [category, setCategory] = React.useState(app.category);
  const [rule, setRule] = React.useState<AppRule | null>(null);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [savingMeta, setSavingMeta] = React.useState(false);

  const [requireLaunch, setRequireLaunch] = React.useState(true);
  const [requireStartup, setRequireStartup] = React.useState(false);
  const [inactivityOn, setInactivityOn] = React.useState(false);
  const [inactivity, setInactivity] = React.useState("15");
  const [timeoutOn, setTimeoutOn] = React.useState(false);
  const [timeout, setTimeoutVal] = React.useState("60");
  const [schedule, setSchedule] = React.useState<ScheduleState>(parseSchedule(null));
  const [customRules, setCustomRules] = React.useState("");

  React.useEffect(() => {
    let cancelled = false;
    api
      .getAppRule(app.id, profileId)
      .then((r) => {
        if (cancelled) return;
        setRule(r);
        setRequireLaunch(r.requireAuthOnLaunch);
        setRequireStartup(r.requireAuthAfterStartup);
        setInactivityOn(r.lockAfterInactivityMinutes != null);
        setInactivity(String(r.lockAfterInactivityMinutes ?? 15));
        setTimeoutOn(r.lockAfterTimeoutMinutes != null);
        setTimeoutVal(String(r.lockAfterTimeoutMinutes ?? 60));
        setSchedule(parseSchedule(r.schedule));
        setCustomRules(r.customRules ?? "");
      })
      .catch((e) => {
        if (!cancelled) setLoadError(errorMessage(e));
      });
    return () => {
      cancelled = true;
    };
  }, [app.id, profileId]);

  const saveMeta = async () => {
    setSavingMeta(true);
    try {
      await api.updateApp(app.id, { exePath: app.exePath, name, category });
      toast.success("Application details saved.");
      await onSaved();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSavingMeta(false);
    }
  };

  const buildRuleInput = (): RuleInput => {
    const inact = inactivityOn ? Number(inactivity) : null;
    const tout = timeoutOn ? Number(timeout) : null;
    return {
      requireAuthOnLaunch: requireLaunch,
      requireAuthAfterStartup: requireStartup,
      lockAfterInactivityMinutes: inact && inact > 0 ? Math.round(inact) : null,
      lockAfterTimeoutMinutes: tout && tout > 0 ? Math.round(tout) : null,
      schedule: serializeSchedule(schedule),
      customRules: customRules.trim() ? customRules.trim() : null,
    };
  };

  const saveRules = () => {
    const input = buildRuleInput();
    reauth.require({
      title: "Save protection rules?",
      description: "Changing protection rules is a sensitive operation and requires confirmation.",
      confirmLabel: "Save rules",
      run: async (r) => {
        try {
          await api.saveRule(app.id, input, profileId, r);
          toast.success("Protection rules saved.");
          await onSaved();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  return (
    <>
      <Dialog
        open
        onOpenChange={(o) => {
          if (!o) onClose();
        }}
        title={app.name}
        description={`Details and protection rules - profile: ${profileName}`}
        className="max-w-[600px]"
        footer={
          <>
            <Button variant="secondary" onClick={onClose}>
              Close
            </Button>
            <Button variant="primary" onClick={saveRules} disabled={!rule}>
              Save rules
            </Button>
          </>
        }
      >
        <div className="space-y-5">
          {loadError ? <Alert>{loadError}</Alert> : null}
          <div className="flex items-start gap-3">
            <AppIcon appId={app.id} iconPath={app.iconPath} size={40} />
            <div className="min-w-0 flex-1 grid grid-cols-1 gap-x-4 gap-y-1 text-[12.5px]">
              <div className="flex gap-2">
                <span className="w-24 shrink-0 text-muted-foreground">Publisher</span>
                <span className="truncate text-foreground">{app.publisher ?? "Unknown"}</span>
              </div>
              <div className="flex gap-2">
                <span className="w-24 shrink-0 text-muted-foreground">Executable</span>
                <span className="truncate font-mono text-foreground" title={app.exePath} data-selectable>
                  {app.exePath}
                </span>
              </div>
              <div className="flex gap-2">
                <span className="w-24 shrink-0 text-muted-foreground">File name</span>
                <span className="truncate font-mono text-foreground">{app.exeName}</span>
              </div>
              <div className="flex gap-2">
                <span className="w-24 shrink-0 text-muted-foreground">Added</span>
                <span className="text-foreground">{formatDateTime(app.addedAt)}</span>
              </div>
              <div className="flex gap-2">
                <span className="w-24 shrink-0 text-muted-foreground">Path check</span>
                <span className={app.pathVerified ? "text-success" : "text-warning"}>
                  {app.pathVerified ? "Verified on this computer" : "Path has changed since it was added"}
                </span>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-border p-4 space-y-3">
            <div className="text-[13px] font-semibold text-foreground">Application details</div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="Display name">
                <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
              </Field>
              <Field label="Category">
                <Select value={category} onChange={(e) => setCategory(e.target.value)}>
                  {APP_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </Select>
              </Field>
            </div>
            <Button variant="secondary" size="sm" loading={savingMeta} onClick={saveMeta}>
              Save details
            </Button>
          </div>

          <div className="rounded-xl border border-border p-4 space-y-3.5">
            <div>
              <div className="text-[13px] font-semibold text-foreground">Protection rules</div>
              <div className="text-[12px] text-muted-foreground">
                Rules apply to profile {profileName}. Saving requires confirmation.
              </div>
            </div>
            {!rule ? (
              <div className="text-[12.5px] text-muted-foreground">Loading rules...</div>
            ) : (
              <>
                <label className="flex items-center justify-between gap-4">
                  <span>
                    <span className="block text-[13px] text-foreground">Require authentication when launching</span>
                    <span className="block text-[12px] text-muted-foreground">
                      Close the application and ask for credentials whenever it starts.
                    </span>
                  </span>
                  <Switch checked={requireLaunch} onCheckedChange={setRequireLaunch} />
                </label>
                <label className="flex items-center justify-between gap-4">
                  <span>
                    <span className="block text-[13px] text-foreground">Require authentication after Windows startup</span>
                    <span className="block text-[12px] text-muted-foreground">
                      Also require authentication for autostart launches right after signing in to Windows.
                    </span>
                  </span>
                  <Switch checked={requireStartup} onCheckedChange={setRequireStartup} />
                </label>

                <div className="flex items-center justify-between gap-4">
                  <span className="text-[13px] text-foreground">Lock after inactivity</span>
                  <div className="flex items-center gap-2">
                    <Input
                      type="number"
                      min={1}
                      max={1440}
                      className="w-[86px]"
                      disabled={!inactivityOn}
                      value={inactivity}
                      onChange={(e) => setInactivity(e.target.value)}
                    />
                    <span className="text-[12px] text-muted-foreground">min</span>
                    <Switch checked={inactivityOn} onCheckedChange={setInactivityOn} />
                  </div>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-[13px] text-foreground">Lock after timeout</span>
                  <div className="flex items-center gap-2">
                    <Input
                      type="number"
                      min={1}
                      max={1440}
                      className="w-[86px]"
                      disabled={!timeoutOn}
                      value={timeout}
                      onChange={(e) => setTimeoutVal(e.target.value)}
                    />
                    <span className="text-[12px] text-muted-foreground">min</span>
                    <Switch checked={timeoutOn} onCheckedChange={setTimeoutOn} />
                  </div>
                </div>

                <div className="rounded-lg border border-border p-3 space-y-3">
                  <div className="flex items-center justify-between gap-4">
                    <div>
                      <div className="text-[13px] text-foreground">Schedule</div>
                      <div className="text-[12px] text-muted-foreground">
                        Days and time windows when the rule applies.
                      </div>
                    </div>
                    <Switch checked={schedule.enabled} onCheckedChange={(v) => setSchedule((s) => ({ ...s, enabled: v }))} />
                  </div>
                  {schedule.enabled ? (
                    <>
                      <div className="flex flex-wrap gap-1.5">
                        {WEEKDAYS.map((d, i) => {
                          const on = schedule.days.includes(i);
                          return (
                            <button
                              key={d}
                              type="button"
                              onClick={() =>
                                setSchedule((s) => ({
                                  ...s,
                                  days: on ? s.days.filter((x) => x !== i) : [...s.days, i],
                                }))
                              }
                              className={cn(
                                "h-7 rounded-md border px-2 text-[12px] font-medium",
                                on
                                  ? "border-accent bg-accent-soft text-accent"
                                  : "border-border text-muted-foreground hover:bg-surface-muted",
                              )}
                            >
                              {d}
                            </button>
                          );
                        })}
                      </div>
                      {schedule.windows.map((w, i) => (
                        <div key={i} className="flex items-center gap-2">
                          <Input
                            type="time"
                            className="w-[110px]"
                            value={w.start}
                            onChange={(e) =>
                              setSchedule((s) => ({
                                ...s,
                                windows: s.windows.map((x, j) => (j === i ? { ...x, start: e.target.value } : x)),
                              }))
                            }
                          />
                          <span className="text-[12px] text-muted-foreground">to</span>
                          <Input
                            type="time"
                            className="w-[110px]"
                            value={w.end}
                            onChange={(e) =>
                              setSchedule((s) => ({
                                ...s,
                                windows: s.windows.map((x, j) => (j === i ? { ...x, end: e.target.value } : x)),
                              }))
                            }
                          />
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() =>
                              setSchedule((s) => ({ ...s, windows: s.windows.filter((_, j) => j !== i) }))
                            }
                          >
                            Remove
                          </Button>
                        </div>
                      ))}
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() =>
                          setSchedule((s) => ({ ...s, windows: [...s.windows, { start: "09:00", end: "17:00" }] }))
                        }
                      >
                        Add time window
                      </Button>
                    </>
                  ) : null}
                </div>

                <Field label="Custom rule note" hint="Optional. A note for yourself about this application (not enforced automatically).">
                  <Textarea
                    rows={2}
                    maxLength={500}
                    value={customRules}
                    onChange={(e) => setCustomRules(e.target.value)}
                    placeholder="e.g. Only unlock for work presentations"
                  />
                </Field>
              </>
            )}
          </div>
        </div>
      </Dialog>
      {reauth.dialog}
    </>
  );
}

// ---------------------------------------------------------------------------
// Scan installed apps dialog
// ---------------------------------------------------------------------------

function ScanDialog({
  existingPaths,
  onClose,
  onAdded,
}: {
  existingPaths: Set<string>;
  onClose: () => void;
  onAdded: () => Promise<void>;
}) {
  const [found, setFound] = React.useState<DiscoveredApp[] | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [search, setSearch] = React.useState("");
  const [category, setCategory] = React.useState("All");
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    api
      .scanApps()
      .then((list) => {
        if (cancelled) return;
        setFound(list.filter((d) => !existingPaths.has(d.exePath.toLowerCase())));
      })
      .catch((e) => {
        if (!cancelled) setError(errorMessage(e));
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filtered = (found ?? []).filter((d) => {
    const q = search.trim().toLowerCase();
    if (q && !`${d.name} ${d.publisher ?? ""} ${d.exePath}`.toLowerCase().includes(q)) return false;
    if (category !== "All" && d.category !== category) return false;
    return true;
  });

  const toggle = (path: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const protect = async () => {
    const inputs: AddAppInput[] = (found ?? [])
      .filter((d) => selected.has(d.exePath))
      .map((d) => ({
        exePath: d.exePath,
        name: d.name,
        category: d.category,
        source: d.source || "scan",
        publisher: d.publisher,
      }));
    if (inputs.length === 0) return;
    setBusy(true);
    try {
      const added = await api.addDiscoveredApps(inputs);
      toast.success(`${added.length} application(s) added to protection.`);
      await onAdded();
      onClose();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const selectAllVisible = () => {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const d of filtered) next.add(d.exePath);
      return next;
    });
  };

  return (
    <Dialog
      open
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
      title="Scan installed applications"
      description="Applications found in the Start Menu, desktop shortcuts, and installed programs. NEXLOCK itself is excluded."
      className="max-w-[680px]"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} disabled={selected.size === 0} onClick={protect}>
            <ShieldCheck className="h-4 w-4" /> Protect selected ({selected.size})
          </Button>
        </>
      }
    >
      {error ? <Alert className="mb-3">{error}</Alert> : null}
      <div className="flex flex-col gap-2 sm:flex-row mb-3">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="Search applications"
            className="pl-8"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Select value={category} onChange={(e) => setCategory(e.target.value)} className="sm:w-[150px]">
          <option value="All">All categories</option>
          {APP_CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </Select>
        <Button variant="secondary" onClick={selectAllVisible} disabled={filtered.length === 0}>
          Select all
        </Button>
      </div>

      {found === null ? (
        <PageSpinner />
      ) : found.length === 0 ? (
        <EmptyState
          icon={<Radar className="h-5 w-5" />}
          title="No new applications found"
          description="Every discovered application is already protected, or no Start Menu / desktop shortcuts were found."
        />
      ) : filtered.length === 0 ? (
        <EmptyState icon={<Search className="h-5 w-5" />} title="No matches" description="Try another search." />
      ) : (
        <div className="max-h-[360px] overflow-y-auto rounded-lg border border-border divide-y divide-border">
          {filtered.map((d) => {
            const on = selected.has(d.exePath);
            return (
              <button
                key={d.exePath}
                type="button"
                onClick={() => toggle(d.exePath)}
                className={cn(
                  "flex w-full items-center gap-3 px-3 py-2.5 text-left transition-colors",
                  on ? "bg-accent-soft" : "hover:bg-surface-muted",
                )}
              >
                <span
                  className={cn(
                    "flex h-4 w-4 shrink-0 items-center justify-center rounded border",
                    on ? "border-accent bg-accent text-accent-foreground" : "border-border bg-surface",
                  )}
                >
                  {on ? <Check className="h-3 w-3" /> : null}
                </span>
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-surface-muted text-muted-foreground">
                  <AppWindow className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13.5px] font-medium text-foreground">{d.name}</div>
                  <div className="truncate text-[12px] text-muted-foreground">
                    {d.publisher ?? d.exeName} - {d.exePath}
                  </div>
                </div>
                <Badge variant="neutral">{d.category}</Badge>
              </button>
            );
          })}
        </div>
      )}
    </Dialog>
  );
}
