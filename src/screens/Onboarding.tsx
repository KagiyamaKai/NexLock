import * as React from "react";
import {
  ArrowLeft,
  Check,
  Fingerprint,
  KeyRound,
  Mail,
  Shield,
  ShieldCheck,
  Sparkles,
  UserPlus,
} from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import type { BootstrapState, MfaEnrollment } from "@/lib/types";
import { Alert, Button, Card, CodeInput, Field, Input, PasswordInput, PasswordStrengthMeter } from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";
import { MfaEnrollDialog } from "@/components/MfaEnrollDialog";
import { RecoveryCodesPanel } from "@/components/RecoveryCodes";

type Step = "register" | "verify" | "secure" | "done";

function useCountdown(initial: number) {
  const [seconds, setSeconds] = React.useState(initial);
  React.useEffect(() => {
    setSeconds(initial);
  }, [initial]);
  React.useEffect(() => {
    if (seconds <= 0) return;
    const t = setInterval(() => setSeconds((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(t);
  }, [seconds > 0]); // eslint-disable-line react-hooks/exhaustive-deps
  return [seconds, setSeconds] as const;
}

export function Onboarding({
  bootstrap,
  initialStep,
  onRefresh,
  onGoUnlock,
}: {
  bootstrap: BootstrapState;
  initialStep: "register" | "verify";
  onRefresh: () => Promise<void>;
  onGoUnlock: () => void;
}) {
  const [step, setStep] = React.useState<Step>(initialStep === "verify" && bootstrap.hasAccount ? "verify" : "register");
  const [agentAutostart, setAgentAutostart] = React.useState(false);

  React.useEffect(() => {
    if (step !== "done") return;
    api
      .agentStatus()
      .then((s) => setAgentAutostart(!!s?.autostartEnabled))
      .catch(() => undefined);
  }, [step]);

  // Keep the flow in sync with deep-link verification done by the shell.
  React.useEffect(() => {
    if (step === "verify" && bootstrap.emailVerified) setStep("secure");
  }, [bootstrap.emailVerified, step]);

  // ---- Step 1: register ----
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [confirm, setConfirm] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);

  const register = async () => {
    setError(null);
    if (!email.trim() || !password || !confirm) {
      setError("Fill in your email address and both password fields.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.register(email, password, confirm);
      setPassword("");
      setConfirm("");
      await onRefresh();
      if (result.emailSent) {
        setNotice(`Verification email sent to ${result.email}. It may take a minute to arrive.`);
      } else {
        setNotice(
          `Account created, but the verification email could not be sent${
            result.sendError ? `: ${result.sendError}` : "."
          }`,
        );
      }
      setStep("verify");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  // ---- Step 2: verify email ----
  const [code, setCode] = React.useState("");
  const [resendIn, setResendIn] = useCountdown(0);
  const [verifyError, setVerifyError] = React.useState<string | null>(null);
  const [verifying, setVerifying] = React.useState(false);
  const [resending, setResending] = React.useState(false);

  const verify = async () => {
    setVerifyError(null);
    if (code.length !== 6) {
      setVerifyError("Enter the 6-digit code from your email.");
      return;
    }
    setVerifying(true);
    try {
      await api.verifyEmail(code);
      await onRefresh();
      setStep("secure");
    } catch (e) {
      setVerifyError(errorMessage(e));
    } finally {
      setVerifying(false);
    }
  };

  const resend = async () => {
    setVerifyError(null);
    setResending(true);
    try {
      const result = await api.resendVerification();
      setResendIn(result.resendInSeconds);
      setNotice(
        result.emailSent
          ? "A new verification code was sent."
          : `The code could not be sent${result.sendError ? `: ${result.sendError}` : "."}`,
      );
    } catch (e) {
      setVerifyError(errorMessage(e));
    } finally {
      setResending(false);
    }
  };

  // ---- Step 3: secure account ----
  const [pinOpen, setPinOpen] = React.useState(false);
  const [pinCurrent, setPinCurrent] = React.useState("");
  const [pinTotp, setPinTotp] = React.useState("");
  const [newPin, setNewPin] = React.useState("");
  const [confirmPin, setConfirmPin] = React.useState("");
  const [pinBusy, setPinBusy] = React.useState(false);
  const [pinError, setPinError] = React.useState<string | null>(null);
  const [pinDone, setPinDone] = React.useState(false);

  const savePin = async () => {
    setPinError(null);
    if (newPin.length < 4 || newPin.length > 12) {
      setPinError("PIN must be 4 to 12 digits.");
      return;
    }
    if (newPin !== confirmPin) {
      setPinError("PINs do not match.");
      return;
    }
    setPinBusy(true);
    try {
      await api.setPin({
        currentCredential: pinCurrent,
        currentMethod: "password",
        totp: bootstrap.mfaEnabled ? pinTotp.trim() || null : null,
        newPin,
        confirmPin,
      });
      await onRefresh();
      setPinDone(true);
      setPinOpen(false);
      setPinCurrent("");
      setPinTotp("");
      setNewPin("");
      setConfirmPin("");
    } catch (e) {
      setPinError(errorMessage(e));
    } finally {
      setPinBusy(false);
    }
  };

  const [mfaEnrollment, setMfaEnrollment] = React.useState<MfaEnrollment | null>(null);
  const [mfaDialogOpen, setMfaDialogOpen] = React.useState(false);
  const [mfaSetupOpen, setMfaSetupOpen] = React.useState(false);
  const [mfaPassword, setMfaPassword] = React.useState("");
  const [mfaBusy, setMfaBusy] = React.useState(false);
  const [mfaError, setMfaError] = React.useState<string | null>(null);
  const [newRecoveryCodes, setNewRecoveryCodes] = React.useState<string[] | null>(null);

  const startMfa = async () => {
    setMfaError(null);
    if (!mfaPassword) {
      setMfaError("Enter your master password.");
      return;
    }
    setMfaBusy(true);
    try {
      const enrollment = await api.mfaBeginEnrollment({ method: "password", credential: mfaPassword });
      setMfaPassword("");
      setMfaEnrollment(enrollment);
      setMfaSetupOpen(false);
      setMfaDialogOpen(true);
    } catch (e) {
      setMfaError(errorMessage(e));
    } finally {
      setMfaBusy(false);
    }
  };

  const [helloOpen, setHelloOpen] = React.useState(false);
  const [helloPassword, setHelloPassword] = React.useState("");
  const [helloBusy, setHelloBusy] = React.useState(false);
  const [helloError, setHelloError] = React.useState<string | null>(null);

  const enableHello = async () => {
    setHelloError(null);
    if (!helloPassword) {
      setHelloError("Enter your master password.");
      return;
    }
    setHelloBusy(true);
    try {
      await api.enableHello({ method: "password", credential: helloPassword });
      setHelloPassword("");
      setHelloOpen(false);
      await onRefresh();
    } catch (e) {
      setHelloError(errorMessage(e));
    } finally {
      setHelloBusy(false);
    }
  };

  const steps: { key: Step; label: string }[] = [
    { key: "register", label: "Create account" },
    { key: "verify", label: "Verify email" },
    { key: "secure", label: "Secure account" },
    { key: "done", label: "Done" },
  ];
  const stepIndex = steps.findIndex((s) => s.key === step);

  return (
    <div className="h-full w-full overflow-y-auto bg-background">
      <div className="mx-auto flex min-h-full w-full max-w-[520px] flex-col justify-center px-6 py-10">
        <div className="mb-6 flex flex-col items-center text-center">
          <LogoMark className="h-11 w-11" />
          <div className="mt-2 text-[17px] font-semibold tracking-[0.1em] text-foreground">NEXLOCK</div>
          <div className="mt-1 text-[13px] text-muted-foreground">Protect your applications with one local account</div>
        </div>

        <div className="mb-4 flex items-center justify-center gap-1.5">
          {steps.map((s, i) => (
            <React.Fragment key={s.key}>
              <div
                className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11.5px] font-medium ${
                  i === stepIndex
                    ? "bg-accent-soft text-accent"
                    : i < stepIndex
                      ? "text-success"
                      : "text-muted-foreground"
                }`}
              >
                {i < stepIndex ? <Check className="h-3 w-3" /> : <span>{i + 1}</span>}
                <span className="hidden sm:inline">{s.label}</span>
              </div>
              {i < steps.length - 1 ? <div className="h-px w-3 bg-border" /> : null}
            </React.Fragment>
          ))}
        </div>

        <Card className="p-5">
          {step === "register" ? (
            <div className="space-y-4">
              <div>
                <h2 className="text-[16px] font-semibold text-foreground">Create account</h2>
                <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                  One account per Windows user. Your master password is never stored or sent anywhere.
                </p>
              </div>
              {!bootstrap.smtpConfigured ? (
                <Alert variant="warning">
                  Email delivery is not configured on this computer yet. Registration works, but the verification
                  email can only be sent after SMTP is set up (environment variables or Settings &gt; Email &amp; SMTP
                  after unlocking).
                </Alert>
              ) : null}
              {error ? <Alert>{error}</Alert> : null}
              <Field label="Email address">
                <Input
                  type="email"
                  autoComplete="email"
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </Field>
              <Field label="Master password" hint="At least 10 characters. Avoid common words and personal details.">
                <PasswordInput
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <PasswordStrengthMeter password={password} />
              </Field>
              <Field label="Confirm password" error={confirm && confirm !== password ? "Passwords do not match." : null}>
                <PasswordInput
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && register()}
                />
              </Field>
              <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={register}>
                <UserPlus className="h-4 w-4" /> Create account
              </Button>
              {bootstrap.hasAccount ? (
                <button
                  type="button"
                  onClick={onGoUnlock}
                  className="w-full text-center text-[12.5px] font-medium text-accent hover:underline"
                >
                  Already set up? Unlock
                </button>
              ) : null}
            </div>
          ) : null}

          {step === "verify" ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent-soft text-accent">
                  <Mail className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-[16px] font-semibold text-foreground">Verify your email</h2>
                  <p className="text-[12.5px] text-muted-foreground">
                    Enter the 6-digit code sent to <span className="font-medium text-foreground">{bootstrap.email}</span>
                  </p>
                </div>
              </div>
              {notice ? <Alert variant="info">{notice}</Alert> : null}
              {verifyError ? <Alert>{verifyError}</Alert> : null}
              <div className="flex justify-center py-1">
                <CodeInput value={code} onChange={setCode} autoFocus onEnter={verify} disabled={verifying} />
              </div>
              <Button variant="primary" size="lg" className="w-full" loading={verifying} onClick={verify}>
                Verify email
              </Button>
              <div className="flex items-center justify-between text-[12.5px]">
                <Button variant="ghost" size="sm" loading={resending} disabled={resendIn > 0} onClick={resend}>
                  {resendIn > 0 ? `Resend code (${resendIn}s)` : "Resend code"}
                </Button>
                <button
                  type="button"
                  onClick={async () => {
                    await onRefresh();
                  }}
                  className="font-medium text-accent hover:underline"
                >
                  I verified via email link
                </button>
              </div>
              <p className="text-[12px] text-muted-foreground">
                Tip: the verification email also contains a link. Opening it on this computer completes verification
                automatically.
              </p>
              <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
                <Button variant="ghost" size="sm" onClick={onGoUnlock}>
                  <ArrowLeft className="h-3.5 w-3.5" /> Back to unlock
                </Button>
                {!bootstrap.smtpConfigured ? (
                  <span className="text-[12px] text-muted-foreground">
                    Email delivery is not configured yet. You can still unlock and configure SMTP later in Settings.
                  </span>
                ) : null}
              </div>
            </div>
          ) : null}

          {step === "secure" ? (
            <div className="space-y-4">
              <div>
                <h2 className="text-[16px] font-semibold text-foreground">Secure your account</h2>
                <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                  Optional but recommended. You can change any of these later.
                </p>
              </div>

              {newRecoveryCodes ? (
                <RecoveryCodesPanel
                  codes={newRecoveryCodes}
                  doneLabel="I saved these codes"
                  onDone={() => setNewRecoveryCodes(null)}
                />
              ) : null}

              {/* PIN */}
              <div className="rounded-xl border border-border p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <KeyRound className="mt-0.5 h-4 w-4 text-muted-foreground" />
                    <div>
                      <div className="text-[13.5px] font-medium text-foreground">PIN</div>
                      <div className="text-[12.5px] text-muted-foreground">
                        {bootstrap.pinEnabled || pinDone
                          ? "A 4-12 digit PIN is configured."
                          : "Quick unlock with a 4-12 digit PIN."}
                      </div>
                    </div>
                  </div>
                  {bootstrap.pinEnabled || pinDone ? (
                    <span className="inline-flex items-center gap-1 text-[12px] font-medium text-success">
                      <Check className="h-3.5 w-3.5" /> Enabled
                    </span>
                  ) : (
                    <Button variant="secondary" size="sm" onClick={() => setPinOpen((v) => !v)}>
                      {pinOpen ? "Close" : "Set up PIN"}
                    </Button>
                  )}
                </div>
                {pinOpen && !bootstrap.pinEnabled && !pinDone ? (
                  <div className="mt-3 space-y-3 border-t border-border pt-3">
                    {pinError ? <Alert>{pinError}</Alert> : null}
                    <Field label="Current master password">
                      <PasswordInput value={pinCurrent} onChange={(e) => setPinCurrent(e.target.value)} />
                    </Field>
                    {bootstrap.mfaEnabled ? (
                      <Field label="Google Authenticator code">
                        <Input
                          inputMode="numeric"
                          className="font-mono max-w-[160px]"
                          value={pinTotp}
                          onChange={(e) => setPinTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                        />
                      </Field>
                    ) : null}
                    <div className="grid grid-cols-2 gap-3">
                      <Field label="New PIN">
                        <Input
                          type="password"
                          inputMode="numeric"
                          value={newPin}
                          onChange={(e) => setNewPin(e.target.value.replace(/\D/g, "").slice(0, 12))}
                        />
                      </Field>
                      <Field label="Confirm PIN">
                        <Input
                          type="password"
                          inputMode="numeric"
                          value={confirmPin}
                          onChange={(e) => setConfirmPin(e.target.value.replace(/\D/g, "").slice(0, 12))}
                        />
                      </Field>
                    </div>
                    <Button variant="primary" size="sm" loading={pinBusy} onClick={savePin}>
                      Save PIN
                    </Button>
                  </div>
                ) : null}
              </div>

              {/* MFA */}
              <div className="rounded-xl border border-border p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <Shield className="mt-0.5 h-4 w-4 text-muted-foreground" />
                    <div>
                      <div className="text-[13.5px] font-medium text-foreground">Google Authenticator</div>
                      <div className="text-[12.5px] text-muted-foreground">
                        {bootstrap.mfaEnabled
                          ? "Time-based one-time codes are enabled."
                          : "Add a 6-digit code from Google Authenticator or another TOTP app."}
                      </div>
                    </div>
                  </div>
                  {bootstrap.mfaEnabled ? (
                    <span className="inline-flex items-center gap-1 text-[12px] font-medium text-success">
                      <Check className="h-3.5 w-3.5" /> Enabled
                    </span>
                  ) : (
                    <Button variant="secondary" size="sm" onClick={() => setMfaSetupOpen((v) => !v)}>
                      {mfaSetupOpen ? "Close" : "Set up"}
                    </Button>
                  )}
                </div>
                {mfaSetupOpen && !bootstrap.mfaEnabled ? (
                  <div className="mt-3 space-y-3 border-t border-border pt-3">
                    {mfaError ? <Alert>{mfaError}</Alert> : null}
                    <Field label="Confirm your master password">
                      <PasswordInput
                        value={mfaPassword}
                        onChange={(e) => setMfaPassword(e.target.value)}
                        onKeyDown={(e) => e.key === "Enter" && startMfa()}
                      />
                    </Field>
                    <Button variant="primary" size="sm" loading={mfaBusy} onClick={startMfa}>
                      Show QR code
                    </Button>
                  </div>
                ) : null}
              </div>

              {/* Hello */}
              <div className="rounded-xl border border-border p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <Fingerprint className="mt-0.5 h-4 w-4 text-muted-foreground" />
                    <div>
                      <div className="text-[13.5px] font-medium text-foreground">Windows Hello</div>
                      <div className="text-[12.5px] text-muted-foreground">
                        {!bootstrap.helloAvailable
                          ? "Not available. Set up a Windows Hello PIN, fingerprint, or face sign-in in Windows Settings first."
                          : bootstrap.helloEnabled
                            ? "Windows Hello is enabled for NEXLOCK."
                            : "Use your Windows Hello PIN, fingerprint, or face to unlock."}
                      </div>
                    </div>
                  </div>
                  {bootstrap.helloEnabled ? (
                    <span className="inline-flex items-center gap-1 text-[12px] font-medium text-success">
                      <Check className="h-3.5 w-3.5" /> Enabled
                    </span>
                  ) : (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={!bootstrap.helloAvailable}
                      onClick={() => setHelloOpen((v) => !v)}
                    >
                      {helloOpen ? "Close" : "Enable"}
                    </Button>
                  )}
                </div>
                {helloOpen && !bootstrap.helloEnabled && bootstrap.helloAvailable ? (
                  <div className="mt-3 space-y-3 border-t border-border pt-3">
                    {helloError ? <Alert>{helloError}</Alert> : null}
                    <Field label="Confirm your master password">
                      <PasswordInput
                        value={helloPassword}
                        onChange={(e) => setHelloPassword(e.target.value)}
                        onKeyDown={(e) => e.key === "Enter" && enableHello()}
                      />
                    </Field>
                    <Button variant="primary" size="sm" loading={helloBusy} onClick={enableHello}>
                      Enable Windows Hello
                    </Button>
                  </div>
                ) : null}
              </div>

              <div className="flex items-center justify-between gap-2 pt-1">
                <Button variant="ghost" onClick={() => setStep("done")}>
                  Skip for now
                </Button>
                <Button
                  variant="primary"
                  onClick={async () => {
                    await onRefresh();
                    setStep("done");
                  }}
                >
                  Continue
                </Button>
              </div>
            </div>
          ) : null}

          {step === "done" ? (
            <div className="space-y-4">
              <div className="flex flex-col items-center text-center">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-success/10 text-success">
                  <Sparkles className="h-5 w-5" />
                </div>
                <h2 className="mt-3 text-[16px] font-semibold text-foreground">Your account is ready</h2>
                <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                  Unlock NEXLOCK to start protecting applications. Everything works offline.
                </p>
              </div>
              <div className="space-y-2 rounded-xl border border-border p-4 text-[13px]">
                {[
                  ["Master password", true],
                  ["Email verified", bootstrap.emailVerified],
                  ["PIN", bootstrap.pinEnabled],
                  ["Google Authenticator", bootstrap.mfaEnabled],
                  ["Windows Hello", bootstrap.helloEnabled],
                  ["Start agent with Windows", agentAutostart],
                ].map(([label, on]) => (
                  <div key={String(label)} className="flex items-center justify-between">
                    <span className="text-muted-foreground">{label}</span>
                    {on ? (
                      <span className="inline-flex items-center gap-1 font-medium text-success">
                        <ShieldCheck className="h-3.5 w-3.5" /> Enabled
                      </span>
                    ) : (
                      <span className="text-muted-foreground">Not set up</span>
                    )}
                  </div>
                ))}
              </div>
              <Button variant="primary" size="lg" className="w-full" onClick={onGoUnlock}>
                Open dashboard
              </Button>
            </div>
          ) : null}
        </Card>
      </div>

      <MfaEnrollDialog
        open={mfaDialogOpen}
        enrollment={mfaEnrollment}
        onOpenChange={(o) => {
          setMfaDialogOpen(o);
          if (!o) setMfaEnrollment(null);
        }}
        onConfirmed={async (replaced) => {
          await onRefresh();
          void replaced;
        }}
      />
    </div>
  );
}
