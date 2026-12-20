import * as React from "react";
import {
  CheckCircle2,
  Clock,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldOff,
  Ticket,
  TriangleAlert,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { MfaEnrollment, MfaStatus, RecoveryCodeHistoryItem, SecurityEvent } from "@/lib/types";
import { useReauth } from "@/lib/useReauth";
import { cn, eventLabel, formatDateTime, relativeTime } from "@/lib/utils";
import { MfaEnrollDialog } from "@/components/MfaEnrollDialog";
import { RecoveryCodesPanel } from "@/components/RecoveryCodes";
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
  Spinner,
} from "@/components/ui";

function TotpRing({ remaining }: { remaining: number }) {
  const pct = Math.max(0, Math.min(1, remaining / 30));
  const r = 20;
  const c = 2 * Math.PI * r;
  return (
    <div className="relative h-[52px] w-[52px] shrink-0">
      <svg viewBox="0 0 48 48" className="h-full w-full -rotate-90">
        <circle cx="24" cy="24" r={r} fill="none" stroke="var(--border)" strokeWidth="3.5" />
        <circle
          cx="24"
          cy="24"
          r={r}
          fill="none"
          stroke={remaining <= 5 ? "var(--warning)" : "var(--accent)"}
          strokeWidth="3.5"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - pct)}
          className="transition-[stroke-dashoffset] duration-1000 ease-linear"
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center font-mono text-[13px] font-semibold text-foreground">
        {remaining}
      </div>
    </div>
  );
}

export function GoogleMfa({
  bootstrap,
  refreshBootstrap,
}: {
  bootstrap: {
    mfaEnabled: boolean;
    pinEnabled: boolean;
    helloEnabled: boolean;
    helloAvailable: boolean;
    email: string | null;
    emailVerified: boolean;
  };
  refreshBootstrap: () => Promise<void>;
}) {
  const reauth = useReauth({
    mfaEnabled: bootstrap.mfaEnabled,
    pinEnabled: bootstrap.pinEnabled,
    helloEnabled: bootstrap.helloEnabled,
    helloAvailable: bootstrap.helloAvailable,
  });

  const [status, setStatus] = React.useState<MfaStatus | null>(null);
  const [history, setHistory] = React.useState<RecoveryCodeHistoryItem[]>([]);
  const [events, setEvents] = React.useState<SecurityEvent[]>([]);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [remaining, setRemaining] = React.useState(30);

  const [enrollment, setEnrollment] = React.useState<MfaEnrollment | null>(null);
  const [enrollOpen, setEnrollOpen] = React.useState(false);
  const [newCodes, setNewCodes] = React.useState<string[] | null>(null);

  const load = React.useCallback(async () => {
    try {
      const [s, h, ev] = await Promise.all([
        api.mfaStatus(),
        api.mfaRecoveryHistory(),
        api.mfaEvents(25),
      ]);
      setStatus(s);
      setHistory(h);
      setEvents(ev);
      setLoadError(null);
    } catch (e) {
      setLoadError(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    const tick = () => {
      api
        .mfaTotpRemaining()
        .then(setRemaining)
        .catch(() => undefined);
    };
    void tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, []);

  const startEnable = () => {
    reauth.require({
      title: "Set up Google Authenticator",
      description:
        "Confirm your identity first. You will then scan a QR code and verify a 6-digit code to finish enrollment.",
      confirmLabel: "Show QR code",
      methods: ["password", "pin", "hello"],
      run: async (r) => {
        try {
          const e = await api.mfaBeginEnrollment(r);
          setEnrollment(e);
          setEnrollOpen(true);
        } catch (err) {
          toast.error(errorMessage(err));
          throw err;
        }
      },
    });
  };

  const startReplace = () => {
    reauth.require({
      title: "Replace authenticator",
      description:
        "Confirm with your current authenticator (or a recovery code in the recovery flow) before setting up a new one. Existing recovery codes will be invalidated when the new authenticator is confirmed.",
      confirmLabel: "Start replacement",
      methods: ["password", "pin", "hello"],
      run: async (r) => {
        try {
          const e = await api.mfaBeginReplace(r);
          setEnrollment(e);
          setEnrollOpen(true);
        } catch (err) {
          toast.error(errorMessage(err));
          throw err;
        }
      },
    });
  };

  const regenerate = () => {
    reauth.require({
      title: "Regenerate recovery codes",
      description: "All existing recovery codes stop working immediately. New single-use codes are shown once.",
      confirmLabel: "Regenerate codes",
      methods: ["password", "pin", "hello"],
      run: async (r) => {
        try {
          const result = await api.mfaRegenerateRecoveryCodes(r);
          setNewCodes(result.codes);
          toast.success("New recovery codes generated.");
          await load();
        } catch (err) {
          toast.error(errorMessage(err));
          throw err;
        }
      },
    });
  };

  const disable = () => {
    reauth.require({
      title: "Disable Google Authenticator?",
      description:
        "This lowers the security of your NEXLOCK account. You must confirm with your primary credential and a current authenticator code. Recovery codes will stop working.",
      confirmLabel: "Disable MFA",
      methods: ["password", "pin", "hello"],
      run: async (r) => {
        try {
          await api.mfaDisable(r);
          toast.success("Google Authenticator disabled.");
          await load();
          await refreshBootstrap();
        } catch (err) {
          toast.error(errorMessage(err));
          throw err;
        }
      },
    });
  };

  if (!status && !loadError) {
    return (
      <div>
        <PageHeader title="Google MFA" description="Time-based one-time codes and recovery codes" />
        <PageSpinner />
      </div>
    );
  }

  const enabled = status?.enabled ?? false;
  const remainingCodes = status?.remainingRecoveryCodes ?? 0;
  const totalCodes = status?.totalRecoveryCodes ?? 0;
  const lowCodes = enabled && totalCodes > 0 && remainingCodes <= 2;

  return (
    <div>
      <PageHeader
        title="Google MFA"
        description="Protect sensitive actions and account recovery with Google Authenticator or any TOTP app"
      />

      {loadError ? <Alert className="mb-4">{loadError}</Alert> : null}

      {newCodes ? (
        <div className="mb-4">
          <RecoveryCodesPanel codes={newCodes} doneLabel="I saved the new codes" onDone={() => setNewCodes(null)} />
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader
            icon={<Shield className="h-[18px] w-[18px]" />}
            title="Authenticator status"
            description="RFC 6238 TOTP, 30-second period, 6 digits, SHA-1"
            action={
              enabled ? (
                <Badge variant="success">
                  <CheckCircle2 className="h-3 w-3" /> Enabled
                </Badge>
              ) : (
                <Badge variant="neutral">Not set up</Badge>
              )
            }
          />
          <CardContent className="space-y-4">
            {enabled ? (
              <>
                <div className="flex items-center gap-4 rounded-xl border border-border bg-surface-muted p-4">
                  <TotpRing remaining={remaining} />
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-medium text-foreground">Codes rotate every 30 seconds</div>
                    <div className="mt-0.5 text-[12.5px] text-muted-foreground">
                      Open Google Authenticator on your phone and enter the current 6-digit code for NEXLOCK when
                      asked. Each code can only be used once. Codes work fully offline - no network or clock sync with
                      NEXLOCK is needed beyond your phone's time.
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="rounded-lg border border-border p-3">
                    <div className="text-[12px] text-muted-foreground">Enrolled</div>
                    <div className="mt-0.5 text-[13px] font-medium text-foreground">
                      {status?.enrolledAt ? formatDateTime(status.enrolledAt) : "-"}
                    </div>
                  </div>
                  <div className="rounded-lg border border-border p-3">
                    <div className="text-[12px] text-muted-foreground">Last verified</div>
                    <div className="mt-0.5 text-[13px] font-medium text-foreground">
                      {status?.lastVerifiedAt ? relativeTime(status.lastVerifiedAt) : "Never"}
                    </div>
                  </div>
                  <div className="rounded-lg border border-border p-3">
                    <div className="text-[12px] text-muted-foreground">Recovery codes left</div>
                    <div
                      className={cn(
                        "mt-0.5 text-[13px] font-medium",
                        lowCodes ? "text-warning" : "text-foreground",
                      )}
                    >
                      {remainingCodes} of {totalCodes}
                    </div>
                  </div>
                </div>

                {lowCodes ? (
                  <Alert variant="warning">
                    <span className="inline-flex items-start gap-1.5">
                      <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      You are running low on recovery codes. Regenerate them now and store the new set offline.
                    </span>
                  </Alert>
                ) : null}

                <div className="flex flex-wrap gap-2">
                  <Button variant="secondary" onClick={regenerate}>
                    <RefreshCw className="h-4 w-4" /> Regenerate recovery codes
                  </Button>
                  <Button variant="secondary" onClick={startReplace}>
                    <KeyRound className="h-4 w-4" /> Replace authenticator
                  </Button>
                  <Button variant="ghost" className="text-danger hover:bg-danger/10" onClick={disable}>
                    <ShieldOff className="h-4 w-4" /> Disable Google Authenticator
                  </Button>
                </div>
              </>
            ) : (
              <>
                <Alert variant="info">
                  Google Authenticator is not enabled. Enabling it adds a second factor for sensitive actions such as
                  changing your password, disabling protection, managing recovery codes, and resetting your account.
                  Your registered email must be verified first.
                </Alert>
                {!bootstrap.emailVerified ? (
                  <Alert variant="warning">
                    Verify your email address before enrolling Google Authenticator. You can verify it from the unlock
                    screen or Authentication page.
                  </Alert>
                ) : null}
                <div className="flex items-center gap-3">
                  <Button variant="primary" onClick={startEnable} disabled={!bootstrap.emailVerified}>
                    <Shield className="h-4 w-4" /> Set up Google Authenticator
                  </Button>
                  <span className="text-[12.5px] text-muted-foreground">
                    You will need Google Authenticator (or any TOTP app) on your phone.
                  </span>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            icon={<Ticket className="h-[18px] w-[18px]" />}
            title="Recovery codes"
            description="Single-use codes for when you lose your authenticator"
          />
          <CardContent className="space-y-4">
            {enabled ? (
              <>
                <div className="text-[13px] leading-relaxed text-muted-foreground">
                  Each recovery code looks like <span className="font-mono text-foreground">XXXX-XXXX-XXXX</span> and
                  can be used once, for example on the{" "}
                  <span className="font-medium text-foreground">Forgot password</span> flow or to approve sensitive
                  actions when your phone is unavailable. Using a recovery code does not disable Google Authenticator.
                </div>
                <div>
                  <div className="mb-2 flex items-center justify-between text-[12px] text-muted-foreground">
                    <span>Remaining</span>
                    <span className="font-medium text-foreground">
                      {remainingCodes} / {totalCodes}
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-surface-muted">
                    <div
                      className={cn(
                        "h-full rounded-full transition-all",
                        lowCodes ? "bg-warning" : "bg-success",
                      )}
                      style={{ width: `${totalCodes > 0 ? Math.round((remainingCodes / totalCodes) * 100) : 0}%` }}
                    />
                  </div>
                </div>
                <Alert variant="info">
                  Recovery codes are stored only as salted hashes. NEXLOCK cannot show them again - regenerate a new set
                  if you lost them.
                </Alert>
                <Button variant="secondary" className="w-full" onClick={regenerate}>
                  <RefreshCw className="h-4 w-4" /> Generate new recovery codes
                </Button>
              </>
            ) : (
              <div className="text-[13px] text-muted-foreground">
                Recovery codes are generated automatically when you enable Google Authenticator. You will see them once
                and must save them somewhere safe.
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            icon={<Clock className="h-[18px] w-[18px]" />}
            title="Recovery code history"
            description="Every set of codes ever generated"
          />
          <CardContent>
            {history.length === 0 ? (
              <div className="text-[13px] text-muted-foreground">No recovery codes have been generated yet.</div>
            ) : (
              <div className="divide-y divide-border">
                {history.map((h, i) => (
                  <div key={`${h.createdAt}-${i}`} className="flex items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-foreground">{formatDateTime(h.createdAt)}</div>
                      <div className="text-[12px] text-muted-foreground">
                        {i === 0 ? "Current set" : "Previous set (no longer valid)"}
                      </div>
                    </div>
                    <Badge variant={h.remaining > 0 && i === 0 ? "accent" : "neutral"}>
                      {i === 0 ? `${h.remaining} of ${h.total} left` : `${h.total} codes`}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader
            icon={<Shield className="h-[18px] w-[18px]" />}
            title="Authenticator activity"
            description="Recent MFA and recovery code events"
          />
          <CardContent>
            {events.length === 0 ? (
              <EmptyState
                icon={<Shield className="h-5 w-5" />}
                title="No MFA activity yet"
                description="Events such as enrollment, verification failures, and recovery code use will appear here."
              />
            ) : (
              <div className="divide-y divide-border">
                {events.map((ev) => (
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
      </div>

      <MfaEnrollDialog
        open={enrollOpen}
        enrollment={enrollment}
        onOpenChange={(o) => {
          setEnrollOpen(o);
          if (!o) setEnrollment(null);
        }}
        onConfirmed={async (replaced) => {
          toast.success(replaced ? "Authenticator replaced." : "Google Authenticator enabled.");
          await load();
          await refreshBootstrap();
        }}
      />

      {reauth.dialog}

      {/* Spinner import referenced for completeness of loading states */}
      {status === null ? <Spinner /> : null}
    </div>
  );
}
