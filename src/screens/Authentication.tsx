import * as React from "react";
import {
  Fingerprint,
  KeyRound,
  LockKeyhole,
  Mail,
  Monitor,
  ShieldCheck,
  Ticket,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { BootstrapState, ChangeEmailStartResult, SessionRow } from "@/lib/types";
import { useReauth } from "@/lib/useReauth";
import { formatDateTime, relativeTime } from "@/lib/utils";
import type { PageKey } from "@/components/Sidebar";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CodeInput,
  Dialog,
  Field,
  Input,
  PasswordInput,
  PasswordStrengthMeter,
  Spinner,
} from "@/components/ui";

export function Authentication({
  bootstrap,
  refreshBootstrap,
  navigate,
}: {
  bootstrap: BootstrapState;
  refreshBootstrap: () => Promise<void>;
  navigate: (page: PageKey, section?: string) => void;
}) {
  const reauth = useReauth({
    mfaEnabled: bootstrap.mfaEnabled,
    pinEnabled: bootstrap.pinEnabled,
    helloEnabled: bootstrap.helloEnabled,
    helloAvailable: bootstrap.helloAvailable,
  });

  const [sessions, setSessions] = React.useState<SessionRow[] | null>(null);
  const [pwOpen, setPwOpen] = React.useState(false);
  const [pinOpen, setPinOpen] = React.useState(false);
  const [emailOpen, setEmailOpen] = React.useState(false);
  const [verifyOpen, setVerifyOpen] = React.useState(false);
  const [helloBusy, setHelloBusy] = React.useState(false);

  const loadSessions = React.useCallback(async () => {
    try {
      setSessions(await api.listSessions());
    } catch (e) {
      toast.error(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const enableHello = () => {
    reauth.require({
      title: "Enable Windows Hello?",
      description: "Confirm your identity first. Windows will then ask you to verify with Hello.",
      confirmLabel: "Continue",
      run: async (r) => {
        try {
          await api.enableHello(r);
          toast.success("Windows Hello enabled.");
          await refreshBootstrap();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  const disableHello = () => {
    reauth.require({
      title: "Disable Windows Hello?",
      description: "You will no longer be able to unlock NEXLOCK with Windows Hello.",
      confirmLabel: "Disable",
      run: async (r) => {
        try {
          await api.disableHello(r);
          toast.success("Windows Hello disabled.");
          await refreshBootstrap();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  const removePin = () => {
    reauth.require({
      title: "Remove PIN?",
      description: "The PIN can no longer be used to unlock NEXLOCK or approve sensitive actions.",
      confirmLabel: "Remove PIN",
      run: async (r) => {
        try {
          await api.removePin(r);
          toast.success("PIN removed.");
          await refreshBootstrap();
        } catch (e) {
          toast.error(errorMessage(e));
          throw e;
        }
      },
    });
  };

  const testHello = async () => {
    setHelloBusy(true);
    try {
      const ok = await api.verifyHelloNow();
      if (ok) toast.success("Windows Hello verification succeeded.");
      else toast.error("Windows Hello verification was cancelled or failed.");
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setHelloBusy(false);
    }
  };

  return (
    <div>
      <div className="mb-5">
        <h1 className="text-[22px] font-semibold leading-tight text-foreground">Authentication</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          Manage how you prove it is you - master password, PIN, Windows Hello, and account email
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Master password */}
        <Card>
          <CardHeader
            icon={<LockKeyhole className="h-[18px] w-[18px]" />}
            title="Master password"
            description="Hashed with Argon2id and stored only on this computer"
            action={<Badge variant="success">Configured</Badge>}
          />
          <CardContent className="flex items-center justify-between gap-3">
            <p className="text-[12.5px] text-muted-foreground">
              Changing your password revokes all other sessions and requires your Google Authenticator code when MFA is
              enabled.
            </p>
            <Button variant="secondary" onClick={() => setPwOpen(true)}>
              Change password
            </Button>
          </CardContent>
        </Card>

        {/* PIN */}
        <Card>
          <CardHeader
            icon={<KeyRound className="h-[18px] w-[18px]" />}
            title="PIN"
            description="4-12 digits. Stored as a salted hash."
            action={
              bootstrap.pinEnabled ? <Badge variant="success">Configured</Badge> : <Badge variant="neutral">Not set up</Badge>
            }
          />
          <CardContent className="flex flex-wrap items-center gap-2">
            {bootstrap.pinEnabled ? (
              <>
                <Button variant="secondary" onClick={() => setPinOpen(true)}>
                  Change PIN
                </Button>
                <Button variant="ghost" onClick={removePin}>
                  Remove PIN
                </Button>
              </>
            ) : (
              <Button variant="primary" onClick={() => setPinOpen(true)}>
                Set up PIN
              </Button>
            )}
          </CardContent>
        </Card>

        {/* Windows Hello */}
        <Card>
          <CardHeader
            icon={<Fingerprint className="h-[18px] w-[18px]" />}
            title="Windows Hello"
            description="Use your Windows Hello PIN, fingerprint, or face"
            action={
              bootstrap.helloEnabled ? (
                <Badge variant="success">Enabled</Badge>
              ) : bootstrap.helloAvailable ? (
                <Badge variant="neutral">Available</Badge>
              ) : (
                <Badge variant="neutral">Not available</Badge>
              )
            }
          />
          <CardContent className="space-y-3">
            {!bootstrap.helloAvailable ? (
              <Alert variant="info">
                Windows Hello is not set up on this computer. Add a PIN, fingerprint, or face sign-in in Windows Settings
                &gt; Accounts &gt; Sign-in options, then return here.
              </Alert>
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              {bootstrap.helloEnabled ? (
                <>
                  <Button variant="secondary" loading={helloBusy} onClick={testHello} disabled={!bootstrap.helloAvailable}>
                    Test
                  </Button>
                  <Button variant="ghost" onClick={disableHello}>
                    Disable
                  </Button>
                </>
              ) : (
                <Button variant="primary" onClick={enableHello} disabled={!bootstrap.helloAvailable}>
                  Enable Windows Hello
                </Button>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Recovery codes */}
        <Card>
          <CardHeader
            icon={<Ticket className="h-[18px] w-[18px]" />}
            title="Recovery codes"
            description="Single-use codes for when you lose your authenticator"
            action={
              bootstrap.mfaEnabled ? (
                <Badge variant="accent">Manage in Google MFA</Badge>
              ) : (
                <Badge variant="neutral">Requires MFA</Badge>
              )
            }
          />
          <CardContent className="flex items-center justify-between gap-3">
            <p className="text-[12.5px] text-muted-foreground">
              Recovery codes are generated when Google Authenticator is enabled. View remaining counts, regenerate, or
              review history on the Google MFA page.
            </p>
            <Button variant="secondary" onClick={() => navigate("mfa")}>
              Open Google MFA
            </Button>
          </CardContent>
        </Card>

        {/* Registered email */}
        <Card className="xl:col-span-2">
          <CardHeader
            icon={<Mail className="h-[18px] w-[18px]" />}
            title="Registered email"
            description="Used for verification codes, recovery, and security alerts"
            action={
              bootstrap.emailVerified ? (
                <Badge variant="success">
                  <ShieldCheck className="h-3 w-3" /> Verified
                </Badge>
              ) : (
                <Badge variant="warning">Not verified</Badge>
              )
            }
          />
          <CardContent className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[14px] font-medium text-foreground break-all">{bootstrap.email ?? "No account"}</div>
              {bootstrap.pendingEmail ? (
                <div className="mt-1 text-[12.5px] text-warning">
                  Pending change to {bootstrap.pendingEmail} - waiting for verification.
                </div>
              ) : null}
              {!bootstrap.smtpConfigured ? (
                <div className="mt-1 text-[12.5px] text-muted-foreground">
                  Email delivery is not configured. Configure SMTP in Settings to receive codes.
                </div>
              ) : null}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {!bootstrap.emailVerified && bootstrap.hasAccount ? (
                bootstrap.smtpConfigured ? (
                  <Button variant="primary" onClick={() => setVerifyOpen(true)}>
                    <Mail className="h-4 w-4" /> Verify email
                  </Button>
                ) : (
                  <Button variant="primary" onClick={() => navigate("settings", "sec-email")}>
                    <Mail className="h-4 w-4" /> Set up SMTP
                  </Button>
                )
              ) : null}
              {bootstrap.pendingEmail ? (
                <Button variant="secondary" onClick={() => setEmailOpen(true)}>
                  Finish email change
                </Button>
              ) : (
                <Button variant="secondary" onClick={() => setEmailOpen(true)} disabled={!bootstrap.hasAccount}>
                  Change email
                </Button>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Sessions */}
        <Card className="xl:col-span-2">
          <CardHeader
            icon={<Monitor className="h-[18px] w-[18px]" />}
            title="Active sessions"
            description="Devices where this account is currently unlocked"
            action={
              <Button
                variant="secondary"
                size="sm"
                onClick={async () => {
                  try {
                    const n = await api.revokeOtherSessions();
                    toast.success(`${n} other session(s) revoked.`);
                    await loadSessions();
                  } catch (e) {
                    toast.error(errorMessage(e));
                  }
                }}
              >
                Revoke all others
              </Button>
            }
          />
          <CardContent>
            {sessions === null ? (
              <Spinner />
            ) : sessions.length === 0 ? (
              <div className="text-[13px] text-muted-foreground">No sessions.</div>
            ) : (
              <div className="divide-y divide-border">
                {sessions.map((s) => (
                  <div key={s.id} className="flex items-center gap-3 py-2.5 first:pt-0 last:pb-0">
                    <Monitor className="h-4 w-4 text-muted-foreground shrink-0" />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-[13.5px] font-medium text-foreground">
                        {s.deviceLabel}
                        {s.current ? <Badge variant="accent">This session</Badge> : null}
                        {s.active ? <Badge variant="success">Active</Badge> : <Badge variant="neutral">Revoked</Badge>}
                      </div>
                      <div className="text-[12px] text-muted-foreground">
                        Signed in {formatDateTime(s.createdAt)} - last seen {relativeTime(s.lastSeenAt)} - expires{" "}
                        {formatDateTime(s.expiresAt)}
                      </div>
                    </div>
                    {!s.current && s.active ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={async () => {
                          try {
                            await api.revokeSession(s.id);
                            toast.success("Session revoked.");
                            await loadSessions();
                          } catch (e) {
                            toast.error(errorMessage(e));
                          }
                        }}
                      >
                        Revoke
                      </Button>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <ChangePasswordDialog
        open={pwOpen}
        onOpenChange={setPwOpen}
        mfaEnabled={bootstrap.mfaEnabled}
        onChanged={() => {
          toast.success("Master password changed. Other sessions were revoked.");
          void loadSessions();
        }}
      />
      <PinDialog
        open={pinOpen}
        onOpenChange={setPinOpen}
        hasPin={bootstrap.pinEnabled}
        mfaEnabled={bootstrap.mfaEnabled}
        onSaved={async () => {
          toast.success(bootstrap.pinEnabled ? "PIN changed." : "PIN set up.");
          await refreshBootstrap();
        }}
      />
      <ChangeEmailDialog
        open={emailOpen}
        onOpenChange={setEmailOpen}
        bootstrap={bootstrap}
        reauth={reauth}
        onChanged={async () => {
          await refreshBootstrap();
        }}
      />
      <VerifyEmailDialog
        open={verifyOpen}
        onOpenChange={setVerifyOpen}
        email={bootstrap.email ?? ""}
        mfaEnabled={bootstrap.mfaEnabled}
        onOpenMfa={() => {
          setVerifyOpen(false);
          navigate("mfa");
        }}
        onVerified={async () => {
          await refreshBootstrap();
        }}
      />
      {reauth.dialog}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Change password dialog
// ---------------------------------------------------------------------------

function ChangePasswordDialog({
  open,
  onOpenChange,
  mfaEnabled,
  onChanged,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mfaEnabled: boolean;
  onChanged: () => void;
}) {
  const [current, setCurrent] = React.useState("");
  const [next, setNext] = React.useState("");
  const [confirm, setConfirm] = React.useState("");
  const [totp, setTotp] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (open) {
      setCurrent("");
      setNext("");
      setConfirm("");
      setTotp("");
      setError(null);
    }
  }, [open]);

  const submit = async () => {
    setError(null);
    if (!current || !next || !confirm) {
      setError("Fill in all password fields.");
      return;
    }
    if (next !== confirm) {
      setError("New passwords do not match.");
      return;
    }
    if (mfaEnabled && totp.trim().length !== 6) {
      setError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    setBusy(true);
    try {
      await api.changePassword({
        currentPassword: current,
        newPassword: next,
        confirmPassword: confirm,
        totp: mfaEnabled ? totp.trim() : null,
      });
      onOpenChange(false);
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Change master password"
      description="Your other sessions will be signed out. The new password must be at least 10 characters."
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={submit}>
            Change password
          </Button>
        </>
      }
    >
      <div className="space-y-3.5">
        {error ? <Alert>{error}</Alert> : null}
        <Field label="Current password">
          <PasswordInput autoFocus value={current} onChange={(e) => setCurrent(e.target.value)} />
        </Field>
        <Field label="New password">
          <PasswordInput value={next} onChange={(e) => setNext(e.target.value)} />
          <PasswordStrengthMeter password={next} />
        </Field>
        <Field label="Confirm new password" error={confirm && confirm !== next ? "Passwords do not match." : null}>
          <PasswordInput value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </Field>
        {mfaEnabled ? (
          <Field label="Google Authenticator code">
            <Input
              inputMode="numeric"
              placeholder="6-digit code"
              className="font-mono tracking-[0.3em] max-w-[180px]"
              value={totp}
              onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
            />
          </Field>
        ) : null}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// PIN dialog
// ---------------------------------------------------------------------------

function PinDialog({
  open,
  onOpenChange,
  hasPin,
  mfaEnabled,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  hasPin: boolean;
  mfaEnabled: boolean;
  onSaved: () => Promise<void>;
}) {
  const [method, setMethod] = React.useState<"password" | "pin">("password");
  const [current, setCurrent] = React.useState("");
  const [totp, setTotp] = React.useState("");
  const [pin, setPin] = React.useState("");
  const [confirm, setConfirm] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (open) {
      setMethod("password");
      setCurrent("");
      setTotp("");
      setPin("");
      setConfirm("");
      setError(null);
    }
  }, [open]);

  const submit = async () => {
    setError(null);
    if (!current) {
      setError(method === "pin" ? "Enter your current PIN." : "Enter your master password.");
      return;
    }
    if (pin.length < 4 || pin.length > 12) {
      setError("PIN must be 4 to 12 digits.");
      return;
    }
    if (pin !== confirm) {
      setError("PINs do not match.");
      return;
    }
    if (mfaEnabled && totp.trim().length !== 6) {
      setError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    setBusy(true);
    try {
      await api.setPin({
        currentCredential: current,
        currentMethod: method,
        totp: mfaEnabled ? totp.trim() : null,
        newPin: pin,
        confirmPin: confirm,
      });
      onOpenChange(false);
      await onSaved();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={hasPin ? "Change PIN" : "Set up PIN"}
      description="Choose 4 to 12 digits. Avoid obvious sequences like 1234 or your birth year."
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={submit}>
            {hasPin ? "Change PIN" : "Save PIN"}
          </Button>
        </>
      }
    >
      <div className="space-y-3.5">
        {error ? <Alert>{error}</Alert> : null}
        {hasPin ? (
          <div className="flex gap-2">
            {(["password", "pin"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => {
                  setMethod(m);
                  setCurrent("");
                }}
                className={`h-8 rounded-lg border px-3 text-[12.5px] font-medium ${
                  method === m
                    ? "border-accent bg-accent-soft text-accent"
                    : "border-border text-muted-foreground hover:bg-surface-muted"
                }`}
              >
                {m === "password" ? "Use master password" : "Use current PIN"}
              </button>
            ))}
          </div>
        ) : null}
        <Field label={method === "pin" ? "Current PIN" : "Current master password"}>
          {method === "pin" ? (
            <Input
              type="password"
              inputMode="numeric"
              autoFocus
              value={current}
              onChange={(e) => setCurrent(e.target.value.replace(/\D/g, "").slice(0, 12))}
            />
          ) : (
            <PasswordInput autoFocus value={current} onChange={(e) => setCurrent(e.target.value)} />
          )}
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="New PIN">
            <Input
              type="password"
              inputMode="numeric"
              value={pin}
              onChange={(e) => setPin(e.target.value.replace(/\D/g, "").slice(0, 12))}
            />
          </Field>
          <Field label="Confirm new PIN" error={confirm && confirm !== pin ? "PINs do not match." : null}>
            <Input
              type="password"
              inputMode="numeric"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value.replace(/\D/g, "").slice(0, 12))}
            />
          </Field>
        </div>
        {mfaEnabled ? (
          <Field label="Google Authenticator code">
            <Input
              inputMode="numeric"
              placeholder="6-digit code"
              className="font-mono tracking-[0.3em] max-w-[180px]"
              value={totp}
              onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
            />
          </Field>
        ) : null}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Verify registered email dialog
// ---------------------------------------------------------------------------

function VerifyEmailDialog({
  open,
  onOpenChange,
  email,
  mfaEnabled,
  onOpenMfa,
  onVerified,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  email: string;
  mfaEnabled: boolean;
  onOpenMfa: () => void;
  onVerified: () => Promise<void>;
}) {
  const [code, setCode] = React.useState("");
  const [resendIn, setResendIn] = React.useState(0);
  const [sending, setSending] = React.useState(false);
  const [verifying, setVerifying] = React.useState(false);
  const [askMfa, setAskMfa] = React.useState(false);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setCode("");
    setAskMfa(false);
    setNotice(null);
    setError(null);
  }, [open]);

  React.useEffect(() => {
    if (resendIn <= 0) return;
    const t = setInterval(() => setResendIn((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(t);
  }, [resendIn > 0]); // eslint-disable-line react-hooks/exhaustive-deps

  const sendCode = async () => {
    setError(null);
    setNotice(null);
    setSending(true);
    try {
      const res = await api.resendVerification();
      setResendIn(res.resendInSeconds || 0);
      if (res.emailSent) {
        setNotice(`Verification code sent to ${email}. Check your inbox (and spam folder).`);
      } else {
        setError(`Could not send verification email${res.sendError ? `: ${res.sendError}` : "."}`);
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSending(false);
    }
  };

  const verify = async () => {
    setError(null);
    if (code.length !== 6) {
      setError("Enter the 6-digit code from your email.");
      return;
    }
    setVerifying(true);
    try {
      await api.verifyEmail(code);
      toast.success(`Email address ${email} verified.`);
      await onVerified();
      if (!mfaEnabled) {
        setAskMfa(true);
      } else {
        onOpenChange(false);
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setVerifying(false);
    }
  };

  if (askMfa) {
    return (
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title="Email verified!"
        description="Want to add Google Authenticator (MFA) for stronger protection?"
        footer={
          <>
            <Button variant="secondary" onClick={() => onOpenChange(false)}>
              Maybe later
            </Button>
            <Button variant="primary" onClick={onOpenMfa}>
              <ShieldCheck className="h-4 w-4" /> Set up Google MFA
            </Button>
          </>
        }
      >
        <Alert variant="success">
          Your email address <span className="font-medium">{email}</span> is now verified. Adding Google Authenticator
          gives you a strong second factor against unauthorized unlocks, quits, and uninstalls.
        </Alert>
      </Dialog>
    );
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Verify your email address"
      description={`Send a 6-digit verification code to ${email} and enter it below.`}
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={verifying}>
            Cancel
          </Button>
          <Button variant="primary" loading={verifying} onClick={() => void verify()}>
            Verify email
          </Button>
        </>
      }
    >
      <div className="space-y-3.5">
        {notice ? <Alert variant="success">{notice}</Alert> : null}
        {error ? <Alert>{error}</Alert> : null}
        <div className="flex justify-center py-1">
          <CodeInput value={code} onChange={setCode} autoFocus onEnter={() => void verify()} disabled={verifying} />
        </div>
        <div className="flex items-center justify-between text-[12.5px]">
          <Button
            variant="secondary"
            size="sm"
            loading={sending}
            disabled={resendIn > 0}
            onClick={() => void sendCode()}
          >
            {resendIn > 0 ? `Send again (${resendIn}s)` : "Send verification code"}
          </Button>
          <button
            type="button"
            className="font-medium text-accent hover:underline"
            onClick={async () => {
              await onVerified();
              onOpenChange(false);
            }}
          >
            I verified via link
          </button>
        </div>
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Change email dialog
// ---------------------------------------------------------------------------

function ChangeEmailDialog({
  open,
  onOpenChange,
  bootstrap,
  reauth,
  onChanged,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  bootstrap: BootstrapState;
  reauth: ReturnType<typeof useReauth>;
  onChanged: () => Promise<void>;
}) {
  const [newEmail, setNewEmail] = React.useState("");
  const [pending, setPending] = React.useState<ChangeEmailStartResult | null>(null);
  const [code, setCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (open) {
      setNewEmail("");
      setPending(null);
      setCode("");
      setError(null);
    }
  }, [open]);

  const start = () => {
    setError(null);
    const target = newEmail.trim();
    if (!target) {
      setError("Enter the new email address.");
      return;
    }
    onOpenChange(false);
    reauth.require({
      title: "Confirm email change",
      description: "Changing your registered email requires your primary credential and Google Authenticator code when MFA is enabled.",
      confirmLabel: "Send verification code",
      run: async (r) => {
        try {
          const res = await api.beginEmailChange(r, target);
          setPending(res);
          onOpenChange(true);
          if (!res.emailSent) {
            setError(
              `Verification email could not be sent${res.sendError ? `: ${res.sendError}` : "."} You can resend below once email delivery works.`,
            );
          }
          await onChanged();
        } catch (e) {
          setError(errorMessage(e));
          onOpenChange(true);
          throw e;
        }
      },
    });
  };

  const verify = async () => {
    setError(null);
    if (code.length !== 6) {
      setError("Enter the 6-digit code sent to the new address.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.verifyEmailChange(code);
      toast.success(`Email address changed to ${res.email}.`);
      await onChanged();
      onOpenChange(false);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const resend = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await api.resendEmailChange();
      setPending(res);
      if (res.emailSent) toast.success("A new verification code was sent.");
      else setError(`Verification email could not be sent${res.sendError ? `: ${res.sendError}` : "."}`);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    try {
      await api.cancelEmailChange();
      await onChanged();
    } catch {
      // ignore
    }
    onOpenChange(false);
  };

  const showingCode = !!pending || !!bootstrap.pendingEmail;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o && showingCode) void cancel();
        else onOpenChange(o);
      }}
      title={showingCode ? "Verify your new email" : "Change registered email"}
      description={
        showingCode
          ? `Enter the 6-digit code sent to ${pending?.newEmail ?? bootstrap.pendingEmail ?? "your new address"}.`
          : "We will send a verification code to the new address and notify your current address."
      }
      footer={
        showingCode ? (
          <>
            <Button variant="secondary" onClick={cancel} disabled={busy}>
              Cancel change
            </Button>
            <Button variant="primary" loading={busy} onClick={verify}>
              Verify new email
            </Button>
          </>
        ) : (
          <>
            <Button variant="secondary" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={start}>
              Continue
            </Button>
          </>
        )
      }
    >
      <div className="space-y-3.5">
        {error ? <Alert>{error}</Alert> : null}
        {showingCode ? (
          <>
            <div className="flex justify-center py-1">
              <CodeInput value={code} onChange={setCode} autoFocus onEnter={verify} disabled={busy} />
            </div>
            <div className="flex justify-center">
              <Button variant="ghost" size="sm" loading={busy} onClick={resend}>
                Resend code
              </Button>
            </div>
            <p className="text-[12px] text-muted-foreground text-center">
              The old address stays active until the new one is verified.
            </p>
          </>
        ) : (
          <>
            <Field label="Current email">
              <Input value={bootstrap.email ?? ""} disabled />
            </Field>
            <Field label="New email address">
              <Input
                type="email"
                autoFocus
                placeholder="new@example.com"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && start()}
              />
            </Field>
          </>
        )}
      </div>
    </Dialog>
  );
}
