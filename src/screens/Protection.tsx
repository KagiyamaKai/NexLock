import * as React from "react";
import {
  Clock,
  Info,
  Lock,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserRound,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { AgentStatus, AppRule, Profile, ProtectedApp } from "@/lib/types";
import { useReauth } from "@/lib/useReauth";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  ConfirmDialog,
  Dialog,
  Field,
  Input,
  PageHeader,
  SettingRow,
  Spinner,
  Switch,
  Textarea,
} from "@/components/ui";

export function Protection({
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

  const [agent, setAgent] = React.useState<AgentStatus | null | undefined>(undefined);
  const [profiles, setProfiles] = React.useState<Profile[]>([]);
  const [apps, setApps] = React.useState<ProtectedApp[]>([]);
  const [starting, setStarting] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [elevatingUi, setElevatingUi] = React.useState(false);
  const [appElevated, setAppElevated] = React.useState(false);
  const [guardDiag, setGuardDiag] = React.useState<string | null>(null);
  const [confirmLock, setConfirmLock] = React.useState(false);
  const [profileDialog, setProfileDialog] = React.useState<{ mode: "create" } | { mode: "edit"; profile: Profile } | null>(null);
  const [deleting, setDeleting] = React.useState<Profile | null>(null);
  const [profileName, setProfileName] = React.useState("");
  const [profileDesc, setProfileDesc] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [status, profs, list, isAdmin] = await Promise.all([
        api.agentStatus(),
        api.listProfiles(),
        api.listApps(),
        api.appElevated(),
      ]);
      setAgent(status);
      setProfiles(profs);
      setApps(list);
      setAppElevated(isAdmin);
    } catch (e) {
      toast.error(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(async () => {
      try {
        setAgent(await api.agentStatus());
      } catch {
        // ignore
      }
    }, 2000);
    return () => clearInterval(t);
  }, [load]);

  const startAgent = async () => {
    setStarting(true);
    try {
      const status = await api.agentStart();
      setAgent(status);
      toast.success("Protection agent started.");
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setStarting(false);
    }
  };

  const pause = () => {
    reauth.require({
      title: "Pause protection?",
      description: "While paused, protected applications can be opened without authentication. Pausing is recorded in the activity log.",
      confirmLabel: "Pause protection",
      run: async (r) => {
        try {
          await api.pauseProtection(r);
          toast.success("Protection paused. Remember to resume it.");
          await load();
          await refreshBootstrap();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  const resume = async () => {
    setBusy(true);
    try {
      await api.resumeProtection();
      toast.success("Protection resumed.");
      await load();
      await refreshBootstrap();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleAutostart = async (enabled: boolean) => {
    try {
      await api.agentSetAutostart(enabled);
      toast.success(enabled ? "The agent will start when you sign in to Windows." : "Agent autostart disabled.");
      await load();
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  const installElevated = async () => {
    setBusy(true);
    try {
      const msg = await api.agentInstallElevated();
      toast.success(msg || "Elevated agent task installed.");
      await load();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const removeElevated = async () => {
    setBusy(true);
    try {
      await api.agentRemoveElevated();
      toast.success("Elevated agent task removed.");
      await load();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const installGuardService = async () => {
    setBusy(true);
    try {
      const msg = await api.guardServiceInstall();
      toast.success(msg || "Windows Guard Service installed and running.");
      await load();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const removeGuardService = async () => {
    setBusy(true);
    try {
      await api.guardServiceRemove();
      toast.success("Windows Guard Service removed.");
      await load();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const verifyGuardService = async () => {
    setBusy(true);
    try {
      const diag = await api.guardServiceDiagnose();
      if (!diag.installed) {
        setGuardDiag("Service is not installed. Click Install guard service to set it up.");
        return;
      }
      if (diag.running) {
        setGuardDiag(null);
        toast.success("Windows Guard Service is running normally.");
        await load();
        return;
      }
      setGuardDiag(`Windows reported: ${diag.detail}. Attempting to start...`);
      await api.guardServiceStart();
      const after = await api.guardServiceDiagnose();
      if (after.running) {
        setGuardDiag(null);
        toast.success("Windows Guard Service started successfully.");
      } else {
        setGuardDiag(`Service is still stopped: ${after.detail}. Check Windows Event Viewer (Application/System) for NEXLOCKGuard.`);
      }
      await load();
    } catch (e) {
      const msg = errorMessage(e);
      setGuardDiag(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  const restartAsAdmin = async () => {
    setElevatingUi(true);
    try {
      await api.relaunchAsAdmin();
    } catch (e) {
      toast.error(errorMessage(e));
      setElevatingUi(false);
    }
  };

  const openCreate = () => {
    setProfileName("");
    setProfileDesc("");
    setProfileDialog({ mode: "create" });
  };

  const openEdit = (p: Profile) => {
    setProfileName(p.name);
    setProfileDesc(p.description ?? "");
    setProfileDialog({ mode: "edit", profile: p });
  };

  const submitProfile = () => {
    if (!profileDialog) return;
    const name = profileName.trim();
    const desc = profileDesc.trim() || null;
    if (!name) {
      toast.error("Enter a profile name.");
      return;
    }
    const mode = profileDialog.mode;
    const target = profileDialog.mode === "edit" ? profileDialog.profile : null;
    setProfileDialog(null);
    reauth.require({
      title: mode === "create" ? "Create protection profile?" : "Rename protection profile?",
      confirmLabel: mode === "create" ? "Create profile" : "Save changes",
      run: async (r) => {
        try {
          if (mode === "create") await api.createProfile({ name, description: desc }, r);
          else if (target) await api.updateProfile(target.id, { name, description: desc }, r);
          toast.success(mode === "create" ? "Profile created." : "Profile updated.");
          await load();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  const activateProfile = (p: Profile) => {
    if (p.active) return;
    reauth.require({
      title: `Switch to profile ${p.name}?`,
      description: "The active profile controls which protection rules apply to your applications.",
      confirmLabel: "Switch profile",
      run: async (r) => {
        try {
          await api.setActiveProfile(p.id, r);
          toast.success(`Active profile: ${p.name}`);
          await load();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  const guestProfile = profiles.find((p) => p.isGuest);
  const defaultProfile = profiles.find((p) => p.isDefault);
  const guestActive = !!guestProfile?.active;

  const scheduled = apps.filter((a) => a.enabled && a.rule && (a.rule.schedule || a.rule.lockAfterInactivityMinutes || a.rule.lockAfterTimeoutMinutes));

  const describeRule = (rule: AppRule): string => {
    const parts: string[] = [];
    if (rule.lockAfterInactivityMinutes) parts.push(`locks after ${rule.lockAfterInactivityMinutes} min inactivity`);
    if (rule.lockAfterTimeoutMinutes) parts.push(`locks after ${rule.lockAfterTimeoutMinutes} min`);
    if (rule.schedule) {
      try {
        const s = JSON.parse(rule.schedule) as { days?: number[]; windows?: [string, string][] };
        const days = (s.days ?? []).map((d) => ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][d] ?? d).join(",");
        const win = (s.windows ?? []).map((w) => `${w[0]}-${w[1]}`).join(", ");
        parts.push(`schedule ${days || "every day"}${win ? ` ${win}` : ""}`);
      } catch {
        parts.push("custom schedule");
      }
    }
    return parts.join("; ");
  };

  return (
    <div>
      <PageHeader title="Protection" description="Background monitoring, profiles, and enforcement details" />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Agent status */}
        <Card>
          <CardHeader
            icon={<ShieldCheck className="h-[18px] w-[18px]" />}
            title="Protection agent"
            description="Monitors protected applications in the background"
            action={
              agent === undefined ? (
                <Spinner />
              ) : agent?.running ? (
                agent.paused ? (
                  <Badge variant="warning">Paused</Badge>
                ) : (
                  <Badge variant="success">Running</Badge>
                )
              ) : (
                <Badge variant="danger">Stopped</Badge>
              )
            }
          />
          <CardContent className="space-y-4">
            {agent === undefined ? (
              <div className="text-[13px] text-muted-foreground">Checking agent status...</div>
            ) : agent ? (
              <>
                <div className="grid grid-cols-2 gap-3 text-[13px]">
                  <div className="rounded-lg border border-border bg-surface-muted p-3">
                    <div className="text-[12px] text-muted-foreground">Privilege level</div>
                    <div className="mt-0.5 font-medium text-foreground">
                      {agent.elevated ? "Elevated (administrator)" : "Standard user"}
                    </div>
                  </div>
                  <div className="rounded-lg border border-border bg-surface-muted p-3">
                    <div className="text-[12px] text-muted-foreground">Active profile</div>
                    <div className="mt-0.5 font-medium text-foreground">{agent.profile}</div>
                  </div>
                  <div className="rounded-lg border border-border bg-surface-muted p-3">
                    <div className="text-[12px] text-muted-foreground">Protected apps loaded</div>
                    <div className="mt-0.5 font-medium text-foreground">{agent.protectedCount}</div>
                  </div>
                  <div className="rounded-lg border border-border bg-surface-muted p-3">
                    <div className="text-[12px] text-muted-foreground">Pending unlock</div>
                    <div className="mt-0.5 font-medium text-foreground">{agent.pendingAppName ?? "None"}</div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  {agent.paused ? (
                    <Button variant="primary" loading={busy} onClick={resume}>
                      <Play className="h-4 w-4" /> Resume protection
                    </Button>
                  ) : (
                    <Button variant="secondary" onClick={pause} disabled={agent.paused}>
                      <Pause className="h-4 w-4" /> Pause protection
                    </Button>
                  )}
                  <Button variant="secondary" onClick={() => setConfirmLock(true)}>
                    <Lock className="h-4 w-4" /> Lock all applications
                  </Button>
                </div>
                <div className="border-t border-border pt-1">
                  <SettingRow
                    title="Start agent with Windows"
                    description="Runs nexlock-agent.exe at sign-in for this Windows user."
                  >
                    <Switch
                      checked={agent.autostartEnabled}
                      onCheckedChange={toggleAutostart}
                      aria-label="Agent autostart"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Elevated agent task (optional)"
                    description="Installs a highest-privilege Task Scheduler logon task and elevates the agent now so it can also stop elevated apps."
                  >
                    {agent.elevatedTaskInstalled ? (
                      <Button variant="secondary" size="sm" loading={busy} onClick={removeElevated}>
                        Remove task
                      </Button>
                    ) : (
                      <Button variant="secondary" size="sm" loading={busy} onClick={installElevated}>
                        <ShieldAlert className="h-4 w-4" /> Install elevated task
                      </Button>
                    )}
                  </SettingRow>
                  <SettingRow
                    title="Windows Guard Service (Auto-Recovery)"
                    badge={
                      agent.guardServiceInstalled ? (
                        <Badge variant={agent.guardServiceRunning ? "success" : "warning"}>
                          {agent.guardServiceRunning ? "Running" : "Stopped"}
                        </Badge>
                      ) : undefined
                    }
                    description="Runs NEXLOCKGuard in the background as a Windows Service and automatically wakes and restarts the guard if stopped in Task Manager."
                  >
                    {agent.guardServiceInstalled ? (
                      <>
                        {!agent.guardServiceRunning ? (
                          <Button variant="primary" size="sm" loading={busy} onClick={verifyGuardService}>
                            <Play className="h-3.5 w-3.5" /> Verify &amp; start
                          </Button>
                        ) : null}
                        <Button variant="secondary" size="sm" loading={busy} onClick={removeGuardService}>
                          Remove service
                        </Button>
                      </>
                    ) : (
                      <Button variant="secondary" size="sm" loading={busy} onClick={installGuardService}>
                        <ShieldCheck className="h-4 w-4" /> Install guard service
                      </Button>
                    )}
                  </SettingRow>
                  {guardDiag ? (
                    <Alert variant="warning" className="my-2">
                      {guardDiag}
                    </Alert>
                  ) : null}
                  <SettingRow
                    title="Administrator mode (this session)"
                    description="Reopens NEXLOCK with Windows UAC administrator rights and elevates the background agent immediately."
                  >
                    {appElevated ? (
                      <Badge variant="success">Administrator</Badge>
                    ) : (
                      <Button variant="secondary" size="sm" loading={elevatingUi} onClick={restartAsAdmin}>
                        <ShieldAlert className="h-4 w-4" /> Run as administrator
                      </Button>
                    )}
                  </SettingRow>
                </div>
              </>
            ) : (
              <>
                <Alert variant="warning">
                  The protection agent is not running, so protected applications are not being enforced right now.
                </Alert>
                <Button variant="primary" loading={starting} onClick={startAgent}>
                  <Play className="h-4 w-4" /> Start agent
                </Button>
              </>
            )}
          </CardContent>
        </Card>

        {/* Profiles */}
        <Card>
          <CardHeader
            icon={<UserRound className="h-[18px] w-[18px]" />}
            title="Profiles"
            description="Rule sets for different situations"
            action={
              <Button variant="secondary" size="sm" onClick={openCreate}>
                <Plus className="h-3.5 w-3.5" /> New profile
              </Button>
            }
          />
          <CardContent className="space-y-4">
            <div className="space-y-2">
              {profiles.map((p) => (
                <div
                  key={p.id}
                  className="flex items-center gap-3 rounded-lg border border-border px-3 py-2.5"
                >
                  <button
                    type="button"
                    role="radio"
                    aria-checked={p.active}
                    aria-label={`Activate profile ${p.name}`}
                    onClick={() => activateProfile(p)}
                    className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                      p.active ? "border-accent" : "border-border"
                    }`}
                  >
                    {p.active ? <span className="h-2 w-2 rounded-full bg-accent" /> : null}
                  </button>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-[13.5px] font-medium text-foreground">{p.name}</span>
                      {p.active ? <Badge variant="accent">Active</Badge> : null}
                      {p.isDefault ? <Badge variant="neutral">Default</Badge> : null}
                      {p.isGuest ? <Badge variant="neutral">Guest</Badge> : null}
                    </div>
                    {p.description ? (
                      <div className="truncate text-[12px] text-muted-foreground">{p.description}</div>
                    ) : null}
                  </div>
                  {!p.isDefault && !p.isGuest ? (
                    <>
                      <Button variant="ghost" size="icon" aria-label={`Rename ${p.name}`} onClick={() => openEdit(p)}>
                        <Pencil className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Delete ${p.name}`}
                        onClick={() => setDeleting(p)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </>
                  ) : null}
                </div>
              ))}
            </div>

            {guestProfile ? (
              <div className="rounded-lg border border-border bg-surface-muted px-3.5 py-1">
                <SettingRow
                  title="Guest mode"
                  description={
                    guestActive
                      ? "Guest profile is active. Leaving guest mode requires authentication."
                      : "Switch to the Guest profile with stricter rules for shared use."
                  }
                >
                  <Switch
                    checked={guestActive}
                    onCheckedChange={(checked) => {
                      const target = checked ? guestProfile : defaultProfile;
                      if (!target) return;
                      reauth.require({
                        title: checked ? "Enter guest mode?" : "Leave guest mode?",
                        description: checked
                          ? "The Guest profile becomes active. Changing settings or leaving guest mode requires authentication."
                          : "The Default profile becomes active again.",
                        confirmLabel: checked ? "Enter guest mode" : "Leave guest mode",
                        run: async (r) => {
                          try {
                            await api.setActiveProfile(target.id, r);
                            toast.success(checked ? "Guest mode enabled." : "Guest mode disabled.");
                            await load();
                          } catch (e) {
                            toast.error(errorMessage(e));
                            throw e;
                          }
                        },
                      });
                    }}
                    aria-label="Guest mode"
                  />
                </SettingRow>
              </div>
            ) : null}
          </CardContent>
        </Card>

        {/* Scheduled / timed rules summary */}
        <Card>
          <CardHeader
            icon={<Clock className="h-[18px] w-[18px]" />}
            title="Timed and scheduled protection"
            description="Active rules that lock applications automatically"
          />
          <CardContent>
            {scheduled.length === 0 ? (
              <div className="text-[13px] text-muted-foreground">
                No application has inactivity, timeout, or schedule rules in the active profile. Open an application's
                details in Applications to add them.
              </div>
            ) : (
              <div className="divide-y divide-border">
                {scheduled.map((a) => (
                  <div key={a.id} className="flex items-start justify-between gap-3 py-2 first:pt-0 last:pb-0">
                    <span className="text-[13.5px] font-medium text-foreground">{a.name}</span>
                    <span className="text-right text-[12px] text-muted-foreground">
                      {a.rule ? describeRule(a.rule) : ""}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Honest explanation */}
        <Card>
          <CardHeader
            icon={<Info className="h-[18px] w-[18px]" />}
            title="How protection works"
            description="What NEXLOCK enforces and what it cannot"
          />
          <CardContent className="space-y-3 text-[12.5px] leading-relaxed text-muted-foreground">
            <p>
              The background agent <span className="font-mono text-foreground">nexlock-agent.exe</span> checks running
              processes about ten times per second. When a protected executable is started, the agent closes it
              immediately, then asks you to authenticate. After a successful unlock the application is reopened and
              stays unlocked until you close it, the configured timeout or inactivity limit is reached, or you use Lock
              all.
            </p>
            <p>
              Matching uses the full canonical executable path, not just the file name. Processes with a different path
              or name are never terminated. NEXLOCK binaries themselves cannot be protected.
            </p>
            <p className="text-foreground">
              Limitations: the agent runs in user mode. It can only stop processes started by the same Windows user at
              the same privilege level. Elevated applications, processes started by another user or as a service, Safe
              Mode, booting from another operating system, or someone with administrator rights who stops the agent are
              outside its control. Install the optional elevated task or pair NEXLOCK with Windows account protection
              for stronger coverage.
            </p>
          </CardContent>
        </Card>
      </div>

      <ConfirmDialog
        open={confirmLock}
        onOpenChange={setConfirmLock}
        title="Lock all protected applications?"
        description="Every running protected application is closed immediately and all unlocks are cleared."
        confirmLabel="Lock all"
        destructive
        onConfirm={async () => {
          try {
            await api.lockAll();
            toast.success("All protected applications were locked.");
            await load();
          } catch (e) {
            toast.error(errorMessage(e));
            throw e;
          }
        }}
      />

      <Dialog
        open={profileDialog !== null}
        onOpenChange={(o) => {
          if (!o) setProfileDialog(null);
        }}
        title={profileDialog?.mode === "edit" ? "Rename profile" : "New protection profile"}
        description="Profiles keep separate protection rules for your applications."
        footer={
          <>
            <Button variant="secondary" onClick={() => setProfileDialog(null)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={submitProfile}>
              {profileDialog?.mode === "edit" ? "Save changes" : "Create profile"}
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          <Field label="Profile name">
            <Input
              autoFocus
              maxLength={40}
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              placeholder="e.g. Office, Evening, Travel"
            />
          </Field>
          <Field label="Description (optional)">
            <Textarea
              rows={2}
              maxLength={160}
              value={profileDesc}
              onChange={(e) => setProfileDesc(e.target.value)}
            />
          </Field>
        </div>
      </Dialog>

      {deleting ? (
        <DeleteProfileFlow
          profile={deleting}
          reauth={reauth}
          onClose={() => setDeleting(null)}
          onDeleted={async () => {
            await load();
          }}
        />
      ) : null}

      {reauth.dialog}
    </div>
  );
}

function DeleteProfileFlow({
  profile,
  reauth,
  onClose,
  onDeleted,
}: {
  profile: Profile;
  reauth: ReturnType<typeof useReauth>;
  onClose: () => void;
  onDeleted: () => Promise<void>;
}) {
  React.useEffect(() => {
    reauth.require({
      title: `Delete profile ${profile.name}?`,
      description: "Rules stored for this profile are removed. Applications stay protected in other profiles.",
      confirmLabel: "Delete profile",
      run: async (r) => {
        try {
          await api.deleteProfile(profile.id, r);
          toast.success("Profile deleted.");
          onClose();
          await onDeleted();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile.id]);
  return null;
}

// Keep RefreshCw import referenced for future refresh affordance.
void RefreshCw;
