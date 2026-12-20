import * as React from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  Check,
  Cloud,
  CloudOff,
  CloudUpload,
  DownloadCloud,
  LogIn,
  LogOut,
  RefreshCw,
  Server,
  UserPlus,
  WifiOff,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { CloudInboxItem, CloudSyncStatus, SyncQueueRow } from "@/lib/types";
import { cn, formatDateTime, relativeTime } from "@/lib/utils";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  Field,
  Input,
  PasswordInput,
  Tabs,
  TabsList,
  TabsTrigger,
  Tooltip,
} from "./ui";

export function cloudStateMeta(state: string): {
  label: string;
  variant: "neutral" | "accent" | "success" | "warning" | "danger";
  icon: React.ReactNode;
} {
  switch (state) {
    case "synced":
      return { label: "Synced", variant: "success", icon: <Check className="h-3 w-3" /> };
    case "pending":
      return { label: "Pending changes", variant: "accent", icon: <CloudUpload className="h-3 w-3" /> };
    case "retrying":
      return { label: "Retrying", variant: "warning", icon: <RefreshCw className="h-3 w-3" /> };
    case "offline":
      return { label: "Offline", variant: "warning", icon: <WifiOff className="h-3 w-3" /> };
    case "conflict":
      return { label: "Needs attention", variant: "warning", icon: <AlertTriangle className="h-3 w-3" /> };
    case "signed_out":
      return { label: "Signed out", variant: "neutral", icon: <CloudOff className="h-3 w-3" /> };
    default:
      return { label: "Cloud sync off", variant: "neutral", icon: <CloudOff className="h-3 w-3" /> };
  }
}

function queueStatusVariant(status: string): "neutral" | "accent" | "success" | "warning" | "danger" {
  switch (status) {
    case "synced":
      return "success";
    case "pending":
    case "sending":
      return "accent";
    case "conflict":
      return "warning";
    case "failed":
      return "danger";
    default:
      return "neutral";
  }
}

export function CloudSyncCard({ onStatusChange }: { onStatusChange?: () => void }) {
  const [status, setStatus] = React.useState<CloudSyncStatus | null>(null);
  const [queue, setQueue] = React.useState<SyncQueueRow[]>([]);
  const [inbox, setInbox] = React.useState<CloudInboxItem[]>([]);
  const [loadError, setLoadError] = React.useState<string | null>(null);

  const [serverUrl, setServerUrl] = React.useState("");
  const [savingServer, setSavingServer] = React.useState(false);

  const [authTab, setAuthTab] = React.useState<"signin" | "register">("signin");
  const [authEmail, setAuthEmail] = React.useState("");
  const [authPassword, setAuthPassword] = React.useState("");
  const [authBusy, setAuthBusy] = React.useState(false);
  const [authError, setAuthError] = React.useState<string | null>(null);

  const [syncing, setSyncing] = React.useState(false);
  const [signingOut, setSigningOut] = React.useState(false);
  const [showQueue, setShowQueue] = React.useState(false);
  const [showInbox, setShowInbox] = React.useState(false);

  const refresh = React.useCallback(async (withDetails = false) => {
    try {
      const [s, q, i] = await Promise.all([
        api.cloudStatus(),
        api.cloudQueue(30).catch(() => [] as SyncQueueRow[]),
        api.cloudInbox(30).catch(() => [] as CloudInboxItem[]),
      ]);
      setStatus((prev) => {
        if (prev?.serverUrl == null) setServerUrl(s.serverUrl ?? "");
        return s;
      });
      if (withDetails || q.length > 0 || i.length > 0) {
        setQueue(q);
        setInbox(i);
      }
      setLoadError(null);
    } catch (e) {
      setLoadError(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void refresh(true);
    let unlisten: (() => void) | undefined;
    listen("cloud-sync", () => {
      void refresh(true);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      unlisten?.();
    };
  }, [refresh]);

  // When the server URL becomes known from status, seed the input once.
  const seededUrl = React.useRef(false);
  React.useEffect(() => {
    if (!seededUrl.current && status?.serverUrl) {
      seededUrl.current = true;
      setServerUrl(status.serverUrl);
    }
  }, [status?.serverUrl]);

  const saveServer = async () => {
    setSavingServer(true);
    try {
      const s = await api.cloudSetServer(serverUrl.trim());
      setStatus(s);
      toast.success("Cloud server address saved.");
      onStatusChange?.();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSavingServer(false);
    }
  };

  const submitAuth = async () => {
    setAuthError(null);
    if (!authEmail.trim() || !authPassword) {
      setAuthError("Enter your cloud account email and password.");
      return;
    }
    setAuthBusy(true);
    try {
      const creds = {
        email: authEmail.trim(),
        password: authPassword,
        serverUrl: serverUrl.trim() || null,
      };
      const result = authTab === "signin" ? await api.cloudSignIn(creds) : await api.cloudRegister(creds);
      setAuthPassword("");
      setStatus(result.status);
      toast.success(
        authTab === "signin"
          ? `Connected to cloud as ${result.email}.`
          : `Cloud account created for ${result.email}. Signing in...`,
      );
      // The shell triggers the first sync automatically; refresh details shortly after.
      setTimeout(() => void refresh(true), 1200);
      onStatusChange?.();
    } catch (e) {
      setAuthError(errorMessage(e));
    } finally {
      setAuthBusy(false);
    }
  };

  const syncNow = async () => {
    setSyncing(true);
    try {
      const run = await api.cloudSyncNow();
      setStatus(run.status);
      await refresh(true);
      if (run.pushed > 0 || run.pulled > 0 || run.conflicts > 0) {
        toast.success(
          `Sync finished: ${run.pushed} uploaded, ${run.pulled} downloaded${
            run.conflicts > 0 ? `, ${run.conflicts} kept as conflicts` : ""
          }.`,
        );
      } else if (run.status.lastError) {
        toast.error(run.status.lastError);
      } else {
        toast.success("Everything is up to date.");
      }
      onStatusChange?.();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSyncing(false);
    }
  };

  const signOut = async () => {
    setSigningOut(true);
    try {
      const s = await api.cloudSignOut();
      setStatus(s);
      setShowQueue(false);
      setShowInbox(false);
      toast.success("Signed out of cloud sync. Local protection and queued changes are untouched.");
      onStatusChange?.();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSigningOut(false);
    }
  };

  if (!status) {
    return (
      <Card>
        <CardHeader
          icon={<Cloud className="h-[18px] w-[18px]" />}
          title="Cloud sync (Neon)"
          description="Optional encrypted-at-rest backup and cross-device sync"
        />
        <CardContent>
          {loadError ? <Alert>{loadError}</Alert> : <div className="text-[13px] text-muted-foreground">Loading cloud sync status...</div>}
        </CardContent>
      </Card>
    );
  }

  const meta = cloudStateMeta(status.state);
  const signedIn = status.signedIn;

  return (
    <Card>
      <CardHeader
        icon={<Cloud className="h-[18px] w-[18px]" />}
        title="Cloud sync (Neon PostgreSQL)"
        description="Optional account backup and cross-device sync. NEXLOCK stays fully functional offline."
        action={
          <div className="flex items-center gap-2">
            {!status.online && signedIn ? (
              <Tooltip content="The cloud server cannot be reached. Changes are kept in a local queue and retried automatically with backoff.">
                <span className="inline-flex items-center gap-1 rounded-full border border-warning/30 bg-warning/10 px-2 py-0.5 text-[11.5px] font-medium text-warning">
                  <WifiOff className="h-3 w-3" /> Offline
                </span>
              </Tooltip>
            ) : null}
            <Badge variant={meta.variant}>
              {meta.icon}
              {meta.label}
            </Badge>
          </div>
        }
      />
      <CardContent className="space-y-5">
        {loadError ? <Alert>{loadError}</Alert> : null}

        {/* Server */}
        <div>
          <div className="flex items-center gap-2 text-[13px] font-medium text-foreground mb-1.5">
            <Server className="h-4 w-4 text-muted-foreground" /> Sync server
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              placeholder="https://your-nexlock-cloud.example.com"
              value={serverUrl}
              onChange={(e) => setServerUrl(e.target.value)}
              className="font-mono text-[12.5px]"
              spellCheck={false}
              autoComplete="off"
            />
            <Button variant="secondary" loading={savingServer} onClick={saveServer} disabled={!serverUrl.trim()}>
              Save server
            </Button>
          </div>
          <p className="mt-1.5 text-[12px] text-muted-foreground">
            HTTPS address of the self-hosted NEXLOCK cloud backend (included in <span className="font-mono">cloud/</span>).
            The desktop app never connects to PostgreSQL directly and never stores database credentials.
          </p>
        </div>

        {!signedIn ? (
          <div className="rounded-xl border border-border p-4 space-y-4">
            <Tabs
              value={authTab}
              onValueChange={(v) => {
                setAuthTab(v as "signin" | "register");
                setAuthError(null);
              }}
            >
              <TabsList className="w-full">
                <TabsTrigger value="signin" className="flex-1 justify-center">
                  <LogIn className="h-3.5 w-3.5" /> Sign in
                </TabsTrigger>
                <TabsTrigger value="register" className="flex-1 justify-center">
                  <UserPlus className="h-3.5 w-3.5" /> Create cloud account
                </TabsTrigger>
              </TabsList>
            </Tabs>
            {authError ? <Alert>{authError}</Alert> : null}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="Cloud account email">
                <Input
                  type="email"
                  autoComplete="email"
                  placeholder="you@example.com"
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                />
              </Field>
              <Field label="Cloud account password" hint="Different from your local master password. At least 10 characters.">
                <PasswordInput
                  autoComplete={authTab === "signin" ? "current-password" : "new-password"}
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && submitAuth()}
                />
              </Field>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary" loading={authBusy} onClick={submitAuth} disabled={!serverUrl.trim()}>
                {authTab === "signin" ? (
                  <>
                    <LogIn className="h-4 w-4" /> Sign in and sync
                  </>
                ) : (
                  <>
                    <UserPlus className="h-4 w-4" /> Create account and sync
                  </>
                )}
              </Button>
              {!serverUrl.trim() ? (
                <span className="text-[12px] text-warning">Enter and save a sync server address first.</span>
              ) : null}
            </div>
            <p className="text-[12px] leading-relaxed text-muted-foreground">
              The cloud account only stores your email, an Argon2id hash of the cloud password, and an event log of
              your local security activity and configuration. Your master password, PIN, Google Authenticator secret,
              and recovery codes are never uploaded.
            </p>
          </div>
        ) : (
          <>
            {/* Account summary */}
            <div className="flex flex-col gap-3 rounded-xl border border-border p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <div className="text-[12px] text-muted-foreground">Connected cloud account</div>
                <div className="mt-0.5 truncate text-[14px] font-medium text-foreground">{status.email}</div>
                <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
                  <span>Last synced: {status.lastSyncAt ? relativeTime(status.lastSyncAt) : "never"}</span>
                  {status.lastAttemptAt ? <span>Last attempt: {relativeTime(status.lastAttemptAt)}</span> : null}
                </div>
              </div>
              <div className="flex shrink-0 flex-wrap items-center gap-2">
                <Button variant="primary" loading={syncing} onClick={syncNow}>
                  <RefreshCw className={cn("h-4 w-4", syncing && "animate-spin")} /> Sync now
                </Button>
                <Button variant="secondary" loading={signingOut} onClick={signOut}>
                  <LogOut className="h-4 w-4" /> Sign out
                </Button>
              </div>
            </div>

            {/* Counts */}
            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-lg border border-border bg-surface-muted p-3">
                <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
                  <CloudUpload className="h-3.5 w-3.5" /> Waiting to upload
                </div>
                <div className="mt-1 text-[18px] font-semibold text-foreground">{status.pendingEvents}</div>
              </div>
              <div className="rounded-lg border border-border bg-surface-muted p-3">
                <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
                  <AlertTriangle className="h-3.5 w-3.5" /> Failed attempts
                </div>
                <div className="mt-1 text-[18px] font-semibold text-foreground">{status.failedEvents}</div>
              </div>
              <div className="rounded-lg border border-border bg-surface-muted p-3">
                <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
                  <Check className="h-3.5 w-3.5" /> Uploaded
                </div>
                <div className="mt-1 text-[18px] font-semibold text-foreground">{status.syncedEvents}</div>
              </div>
            </div>

            {status.lastError ? (
              <Alert variant={status.state === "conflict" ? "warning" : "info"}>
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <div className="min-w-0">
                    <div className="font-medium">{status.state === "conflict" ? "Sync conflicts" : "Last sync message"}</div>
                    <div className="mt-0.5 break-words">{status.lastError}</div>
                  </div>
                </div>
              </Alert>
            ) : null}

            {status.state === "offline" ? (
              <Alert variant="warning">
                The cloud server is unreachable right now. This is not a problem for local protection: locks, unlocks,
                and settings continue to work, and every change stays queued on this computer until the server is
                reachable again.
              </Alert>
            ) : null}

            {/* Queue */}
            <div>
              <button
                type="button"
                onClick={() => setShowQueue((v) => !v)}
                className="flex w-full items-center justify-between rounded-lg border border-border px-3.5 py-2.5 text-left text-[13px] font-medium text-foreground hover:bg-surface-muted"
              >
                <span className="inline-flex items-center gap-2">
                  <CloudUpload className="h-4 w-4 text-muted-foreground" /> Sync queue ({queue.length})
                </span>
                <span className="text-[12px] font-normal text-muted-foreground">
                  {showQueue ? "Hide" : "Show recent events"}
                </span>
              </button>
              {showQueue ? (
                queue.length === 0 ? (
                  <div className="mt-2 rounded-lg border border-border p-3 text-[12.5px] text-muted-foreground">
                    The queue is empty. New local changes while signed in will appear here.
                  </div>
                ) : (
                  <div className="mt-2 overflow-x-auto rounded-lg border border-border">
                    <table className="w-full border-collapse text-left">
                      <thead>
                        <tr className="border-b border-border bg-surface-muted text-[11.5px] uppercase tracking-wide text-muted-foreground">
                          <th className="px-3 py-2 font-medium">Entity</th>
                          <th className="px-3 py-2 font-medium">Operation</th>
                          <th className="px-3 py-2 font-medium">Status</th>
                          <th className="px-3 py-2 font-medium">Attempts</th>
                          <th className="px-3 py-2 font-medium">Last attempt</th>
                          <th className="px-3 py-2 font-medium">Detail</th>
                        </tr>
                      </thead>
                      <tbody>
                        {queue.map((row) => (
                          <tr key={row.id} className="border-b border-border align-top text-[12.5px] last:border-b-0">
                            <td className="px-3 py-2">
                              <div className="font-medium text-foreground">{row.entityType}</div>
                              <div className="truncate text-[11.5px] text-muted-foreground" title={row.entityId}>
                                {row.entityId}
                              </div>
                            </td>
                            <td className="px-3 py-2 text-muted-foreground">{row.operation}</td>
                            <td className="px-3 py-2">
                              <Badge variant={queueStatusVariant(row.status)}>{row.status}</Badge>
                            </td>
                            <td className="px-3 py-2 text-muted-foreground">{row.attempts}</td>
                            <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">
                              {row.lastAttemptAt ? relativeTime(row.lastAttemptAt) : "Not yet"}
                              {row.nextAttemptAt && row.status !== "synced" ? (
                                <span className="block text-[11.5px]">next {relativeTime(row.nextAttemptAt)}</span>
                              ) : null}
                            </td>
                            <td className="max-w-[260px] px-3 py-2 text-[12px] text-muted-foreground break-words">
                              {row.lastError ?? (row.status === "synced" ? "Confirmed by server" : "-")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              ) : null}
            </div>

            {/* Inbox */}
            <div>
              <button
                type="button"
                onClick={() => setShowInbox((v) => !v)}
                className="flex w-full items-center justify-between rounded-lg border border-border px-3.5 py-2.5 text-left text-[13px] font-medium text-foreground hover:bg-surface-muted"
              >
                <span className="inline-flex items-center gap-2">
                  <DownloadCloud className="h-4 w-4 text-muted-foreground" /> Downloaded from other devices ({inbox.length})
                </span>
                <span className="text-[12px] font-normal text-muted-foreground">{showInbox ? "Hide" : "Show"}</span>
              </button>
              {showInbox ? (
                inbox.length === 0 ? (
                  <div className="mt-2 rounded-lg border border-border p-3 text-[12.5px] text-muted-foreground">
                    No events from other devices yet. Downloaded events are kept for review and are never applied to
                    this computer automatically.
                  </div>
                ) : (
                  <div className="mt-2 divide-y divide-border rounded-lg border border-border">
                    {inbox.map((item) => (
                      <div key={item.eventId} className="flex items-start gap-3 px-3 py-2.5 text-[12.5px]">
                        <div className="min-w-0 flex-1">
                          <div className="font-medium text-foreground">
                            {item.entityType} / {item.operation}
                          </div>
                          <div className="truncate text-[11.5px] text-muted-foreground">#{item.serverSequence} - {item.entityId}</div>
                        </div>
                        <div className="shrink-0 whitespace-nowrap text-[11.5px] text-muted-foreground" title={formatDateTime(item.receivedAt)}>
                          {relativeTime(item.receivedAt)}
                        </div>
                      </div>
                    ))}
                  </div>
                )
              ) : null}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
