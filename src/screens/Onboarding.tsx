import * as React from "react";
import {
  ArrowLeft,
  Check,
  Fingerprint,
  KeyRound,
  Mail,
  Play,
  Save,
  Send,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserPlus,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import { SMTP_PRESETS, type SmtpPreset } from "@/lib/smtpPresets";
import type { AgentStatus, BootstrapState, MfaEnrollment, SmtpSettingsInput } from "@/lib/types";
import {
  Alert,
  Badge,
  Button,
  Card,
  CodeInput,
  Field,
  Input,
  PasswordInput,
  PasswordStrengthMeter,
  Select,
  SettingRow,
  Switch,
} from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";
import { MfaEnrollDialog } from "@/components/MfaEnrollDialog";
import { RecoveryCodesPanel } from "@/components/RecoveryCodes";

type Step = "smtp" | "register" | "verify" | "secure" | "done";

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
  const defaultStep: Step =
    initialStep === "verify" && bootstrap.hasAccount ? "verify" : "smtp";
  const [step, setStep] = React.useState<Step>(defaultStep);

  // ---- Protection / agent status (used in post-registration setup + done) ----
  const [agent, setAgent] = React.useState<AgentStatus | null>(null);
  const [appElevated, setAppElevated] = React.useState(false);
  const [intruderEnabled, setIntruderEnabled] = React.useState(false);
  const [protBusy, setProtBusy] = React.useState(false);
  const [elevatingUi, setElevatingUi] = React.useState(false);

  const loadProtection = React.useCallback(async () => {
    try {
      const [status, isAdmin, ic] = await Promise.all([
        api.agentStatus(),
        api.appElevated(),
        api.getIntruderCaptureOnboarding().catch(() => false),
      ]);
      setAgent(status);
      setAppElevated(isAdmin);
      setIntruderEnabled(ic);
    } catch {
      // Agent may not be started yet during initial onboarding.
    }
  }, []);

  React.useEffect(() => {
    if (step !== "secure" && step !== "done") return;
    void loadProtection();
  }, [step, loadProtection]);

  // Keep the flow in sync with deep-link verification done by the shell.
  React.useEffect(() => {
    if (step === "verify" && bootstrap.emailVerified) setStep("secure");
  }, [bootstrap.emailVerified, step]);

  // ---- Step 1: optional SMTP setup (recommended first) ----
  const [smtpForm, setSmtpForm] = React.useState<SmtpSettingsInput>({
    host: "",
    port: 465,
    tlsMode: "tls",
    username: "",
    password: "",
    senderEmail: "",
    senderName: "NEXLOCK",
  });
  const [smtpPasswordTouched, setSmtpPasswordTouched] = React.useState(false);
  const [smtpPasswordSaved, setSmtpPasswordSaved] = React.useState(false);
  const [smtpBusy, setSmtpBusy] = React.useState(false);
  const [smtpTesting, setSmtpTesting] = React.useState(false);
  const [smtpError, setSmtpError] = React.useState<string | null>(null);
  const [smtpNotice, setSmtpNotice] = React.useState<string | null>(null);
  const [smtpSkippedLocal, setSmtpSkippedLocal] = React.useState(bootstrap.smtpSkipped);

  React.useEffect(() => {
    if (step !== "smtp") return;
    api
      .getSmtpOnboarding()
      .then((info) => {
        setSmtpForm({
          host: info.host,
          port: info.port || 465,
          tlsMode: info.tlsMode || "tls",
          username: info.username,
          password: "",
          senderEmail: info.senderEmail,
          senderName: info.senderName || "NEXLOCK",
        });
        setSmtpPasswordSaved(info.passwordConfigured);
        setSmtpPasswordTouched(false);
      })
      .catch(() => undefined);
  }, [step]);

  const [smtpPresetTip, setSmtpPresetTip] = React.useState<string>("For Gmail, use a 16-character Google App Password.");

  const applyPreset = (p: SmtpPreset) => {
    setSmtpForm((f) => ({
      ...f,
      host: p.host,
      port: p.port,
      tlsMode: p.tlsMode,
      username: f.username || f.senderEmail,
      senderEmail: f.senderEmail || f.username,
    }));
    setSmtpPresetTip(p.tip);
  };

  const canGoBackToSmtp = !bootstrap.hasAccount || (!bootstrap.emailVerified && !bootstrap.smtpConfigured);

  const saveSmtp = async (advance: boolean) => {
    setSmtpError(null);
    setSmtpNotice(null);
    if (!smtpForm.host.trim() || !smtpForm.username.trim() || !smtpForm.senderEmail.trim()) {
      setSmtpError("SMTP host, username, and sender email are required.");
      return;
    }
    if (!smtpPasswordSaved && !smtpForm.password?.trim()) {
      setSmtpError("Enter your SMTP password or app password.");
      return;
    }
    setSmtpBusy(true);
    try {
      const saved = await api.saveSmtpOnboarding({
        ...smtpForm,
        host: smtpForm.host.trim(),
        username: smtpForm.username.trim(),
        senderEmail: smtpForm.senderEmail.trim(),
        senderName: smtpForm.senderName.trim() || "NEXLOCK",
        password: smtpPasswordTouched && smtpForm.password ? smtpForm.password : null,
      });
      setSmtpPasswordSaved(saved.passwordConfigured);
      setSmtpPasswordTouched(false);
      setSmtpSkippedLocal(false);
      await onRefresh();
      if (saved.configured) {
        toast.success("SMTP settings saved.");
        setSmtpNotice("SMTP saved and encrypted with Windows DPAPI.");
        if (advance) {
          setStep(bootstrap.hasAccount ? "verify" : "register");
        }
      } else {
        setSmtpError("SMTP settings are still incomplete. Check your password and server fields.");
      }
    } catch (e) {
      setSmtpError(errorMessage(e));
    } finally {
      setSmtpBusy(false);
    }
  };

  const testSmtp = async () => {
    setSmtpError(null);
    setSmtpNotice(null);
    setSmtpTesting(true);
    try {
      const out = await api.testSmtpOnboarding();
      if (out.sent) {
        setSmtpNotice("Test email sent to your sender address. Check your inbox (and spam folder).");
        toast.success("Test email sent.");
      } else {
        setSmtpError(`Test email failed${out.error ? `: ${String(out.error)}` : "."}`);
      }
    } catch (e) {
      setSmtpError(errorMessage(e));
    } finally {
      setSmtpTesting(false);
    }
  };

  const skipSmtp = async () => {
    try {
      await api.skipSmtpSetup();
    } catch {
      // non-fatal
    }
    setSmtpSkippedLocal(true);
    await onRefresh();
    toast.message("SMTP skipped for now. We'll remind you inside the dashboard.");
    setStep(bootstrap.hasAccount ? "verify" : "register");
  };

  // ---- Step 2: register ----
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
        setStep("verify");
      } else if (!bootstrap.smtpConfigured) {
        setNotice(
          "Account created. Email verification is pending until you configure SMTP in Settings > Email & SMTP.",
        );
        // Move directly to post-registration setup even when unverified so the
        // user can configure protection & MFA right away.
        setStep("secure");
      } else {
        setNotice(
          `Account created, but the verification email could not be sent${
            result.sendError ? `: ${result.sendError}` : "."
          }`,
        );
        setStep("verify");
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  // ---- Step 3: verify email ----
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

  // ---- Step 4: protection & security setup ----
  const toggleAutostart = async (enabled: boolean) => {
    try {
      await api.agentSetAutostart(enabled);
      toast.success(enabled ? "The agent will start when you sign in to Windows." : "Agent autostart disabled.");
      await loadProtection();
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  const installElevated = async () => {
    setProtBusy(true);
    try {
      const msg = await api.agentInstallElevated();
      toast.success(msg || "Elevated agent task installed.");
      await loadProtection();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setProtBusy(false);
    }
  };

  const removeElevated = async () => {
    setProtBusy(true);
    try {
      await api.agentRemoveElevated();
      toast.success("Elevated agent task removed.");
      await loadProtection();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setProtBusy(false);
    }
  };

  const installGuardService = async () => {
    setProtBusy(true);
    try {
      const msg = await api.guardServiceInstall();
      toast.success(msg || "Windows Guard Service installed and running.");
      await loadProtection();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setProtBusy(false);
    }
  };

  const startGuardService = async () => {
    setProtBusy(true);
    try {
      await api.guardServiceStart();
      toast.success("Windows Guard Service started.");
      await loadProtection();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setProtBusy(false);
    }
  };

  const removeGuardService = async () => {
    setProtBusy(true);
    try {
      await api.guardServiceRemove();
      toast.success("Windows Guard Service removed.");
      await loadProtection();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setProtBusy(false);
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
    { key: "smtp", label: "Email (SMTP)" },
    { key: "register", label: "Account" },
    { key: "verify", label: "Verify" },
    { key: "secure", label: "Protect & MFA" },
    { key: "done", label: "Done" },
  ];
  const stepIndex = steps.findIndex((s) => s.key === step);
  const smtpReady = bootstrap.smtpConfigured;

  return (
    <div className="h-full w-full overflow-y-auto bg-background">
      <div className="mx-auto flex min-h-full w-full max-w-[600px] flex-col justify-center px-6 py-10">
        <div className="mb-6 flex flex-col items-center text-center">
          <LogoMark className="h-11 w-11" />
          <div className="mt-2 text-[17px] font-semibold tracking-[0.1em] text-foreground">NEXLOCK</div>
          <div className="mt-1 text-[13px] text-muted-foreground">Protect your applications with one local account</div>
        </div>

        <div className="mb-4 flex flex-wrap items-center justify-center gap-1.5">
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

        <Card className="p-5 sm:p-6">
          {step === "smtp" ? (
            <div className="space-y-4">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-soft text-accent">
                  <Mail className="h-4 w-4" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-[16px] font-semibold text-foreground">Set up email delivery (SMTP)</h2>
                    <Badge variant={smtpReady ? "success" : "accent"}>
                      {smtpReady ? "Configured" : "Recommended first"}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-[12.5px] leading-relaxed text-muted-foreground">
                    Configure your own SMTP server first to improve security — you'll receive email verification codes,
                    password recovery links, and intruder webcam snapshots after 5 failed unlock attempts so you don't
                    have to worry.
                  </p>
                </div>
              </div>

              <Alert variant="info">
                Your SMTP password is encrypted locally with Windows DPAPI and is never sent anywhere except your own
                mail server. You can skip for now and NEXLOCK will gently remind you in the dashboard.
              </Alert>

              {smtpError ? <Alert>{smtpError}</Alert> : null}
              {smtpNotice ? <Alert variant="success">{smtpNotice}</Alert> : null}

              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  {SMTP_PRESETS.map((p) => (
                    <Button key={p.id} variant="secondary" size="sm" onClick={() => applyPreset(p)}>
                      {p.label}
                    </Button>
                  ))}
                </div>
                <div className="text-[11.5px] text-muted-foreground">{smtpPresetTip}</div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field label="SMTP host">
                  <Input
                    value={smtpForm.host}
                    placeholder="smtp.gmail.com"
                    onChange={(e) => setSmtpForm((f) => ({ ...f, host: e.target.value }))}
                    spellCheck={false}
                    autoComplete="off"
                  />
                </Field>
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Port">
                    <Input
                      type="number"
                      min={1}
                      max={65535}
                      value={smtpForm.port}
                      onChange={(e) => setSmtpForm((f) => ({ ...f, port: Number(e.target.value) || 465 }))}
                    />
                  </Field>
                  <Field label="TLS mode">
                    <Select
                      value={smtpForm.tlsMode}
                      onChange={(e) => setSmtpForm((f) => ({ ...f, tlsMode: e.target.value }))}
                    >
                      <option value="tls">Implicit TLS (465)</option>
                      <option value="starttls">STARTTLS (587)</option>
                    </Select>
                  </Field>
                </div>
                <Field label="SMTP username">
                  <Input
                    value={smtpForm.username}
                    placeholder="you@gmail.com"
                    onChange={(e) => setSmtpForm((f) => ({ ...f, username: e.target.value }))}
                    spellCheck={false}
                    autoComplete="off"
                  />
                </Field>
                <Field
                  label="SMTP password / app password"
                  hint={smtpPasswordSaved && !smtpPasswordTouched ? "Saved & encrypted. Leave blank to keep." : undefined}
                >
                  <PasswordInput
                    value={smtpForm.password ?? ""}
                    placeholder={smtpPasswordSaved ? "********" : "App password"}
                    autoComplete="new-password"
                    onChange={(e) => {
                      setSmtpForm((f) => ({ ...f, password: e.target.value }));
                      setSmtpPasswordTouched(true);
                    }}
                  />
                </Field>
                <Field label="Sender email">
                  <Input
                    type="email"
                    value={smtpForm.senderEmail}
                    placeholder="you@gmail.com"
                    onChange={(e) => setSmtpForm((f) => ({ ...f, senderEmail: e.target.value }))}
                    spellCheck={false}
                    autoComplete="off"
                  />
                </Field>
                <Field label="Sender display name">
                  <Input
                    value={smtpForm.senderName}
                    placeholder="NEXLOCK"
                    onChange={(e) => setSmtpForm((f) => ({ ...f, senderName: e.target.value }))}
                  />
                </Field>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="ghost" size="sm" onClick={() => void skipSmtp()}>
                    Skip for now
                  </Button>
                  {smtpReady ? (
                    <Button variant="secondary" size="sm" loading={smtpTesting} onClick={() => void testSmtp()}>
                      <Send className="h-3.5 w-3.5" /> Test email
                    </Button>
                  ) : null}
                </div>
                <div className="flex items-center gap-2">
                  {smtpReady ? (
                    <Button
                      variant="primary"
                      onClick={() => setStep(bootstrap.hasAccount ? "verify" : "register")}
                    >
                      Continue
                    </Button>
                  ) : (
                    <Button variant="primary" loading={smtpBusy} onClick={() => void saveSmtp(true)}>
                      <Save className="h-4 w-4" /> Save &amp; continue
                    </Button>
                  )}
                </div>
              </div>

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

          {step === "register" ? (
            <div className="space-y-4">
              <div>
                <h2 className="text-[16px] font-semibold text-foreground">Create account</h2>
                <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                  One account per Windows user. Your master password is never stored or sent anywhere.
                </p>
              </div>
              {!smtpReady ? (
                <Alert variant="warning">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {smtpSkippedLocal
                        ? "You skipped SMTP setup. Registration works offline, and we'll remind you to set up email delivery & MFA for better security."
                        : "Email delivery (SMTP) is not configured yet. Set it up first for verification, recovery, and intruder photo alerts."}
                    </span>
                    <Button variant="secondary" size="sm" onClick={() => setStep("smtp")}>
                      Set up SMTP
                    </Button>
                  </div>
                </Alert>
              ) : (
                <Alert variant="success">
                  SMTP is configured. A verification email will be sent right after registration.
                </Alert>
              )}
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
              <div className="flex items-center gap-2">
                <Button variant="secondary" size="lg" onClick={() => setStep("smtp")}>
                  <ArrowLeft className="h-4 w-4" />
                </Button>
                <Button variant="primary" size="lg" className="flex-1" loading={busy} onClick={register}>
                  <UserPlus className="h-4 w-4" /> Create account
                </Button>
              </div>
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
              {!smtpReady ? (
                <Alert variant="warning">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>SMTP is not configured yet, so verification emails cannot be sent right now.</span>
                    {canGoBackToSmtp ? (
                      <Button variant="secondary" size="sm" onClick={() => setStep("smtp")}>
                        Set up SMTP
                      </Button>
                    ) : null}
                  </div>
                </Alert>
              ) : null}
              {verifyError ? <Alert>{verifyError}</Alert> : null}
              <div className="flex justify-center py-1">
                <CodeInput value={code} onChange={setCode} autoFocus onEnter={verify} disabled={verifying} />
              </div>
              <Button variant="primary" size="lg" className="w-full" loading={verifying} onClick={verify}>
                Verify email
              </Button>
              <div className="flex items-center justify-between text-[12.5px]">
                <Button variant="ghost" size="sm" loading={resending} disabled={resendIn > 0 || !smtpReady} onClick={resend}>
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
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                <Button variant="ghost" size="sm" onClick={onGoUnlock}>
                  <ArrowLeft className="h-3.5 w-3.5" /> Back to unlock
                </Button>
                <Button variant="secondary" size="sm" onClick={() => setStep("secure")}>
                  Continue to security setup
                </Button>
              </div>
            </div>
          ) : null}

          {step === "secure" ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h2 className="text-[16px] font-semibold text-foreground">Set up protection &amp; security</h2>
                  <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                    Configure background protection and extra security factors. You can change any of these later.
                  </p>
                </div>
                <Badge variant={bootstrap.emailVerified ? "success" : "warning"}>
                  {bootstrap.emailVerified ? "Email verified" : "Email not verified"}
                </Badge>
              </div>

              {notice ? <Alert variant="info">{notice}</Alert> : null}

              {!smtpReady || !bootstrap.mfaEnabled ? (
                <Alert variant="warning">
                  <div className="flex items-start gap-2">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="font-medium">Recommended to improve your security</div>
                      <p className="text-[12px] leading-relaxed">
                        {!smtpReady && !bootstrap.mfaEnabled
                          ? "Set up your own SMTP server first (for email verification, recovery, and intruder photo alerts after 5 failed attempts) and enable Google Authenticator (MFA) so you don't have to worry."
                          : !smtpReady
                            ? "Set up your own SMTP server to receive verification codes, recovery links, and intruder photo alerts after 5 failed unlock attempts."
                            : "Enable Google Authenticator (MFA) below to add a strong second factor against unauthorized unlocks."}
                      </p>
                      {!smtpReady && canGoBackToSmtp ? (
                        <Button variant="secondary" size="sm" className="mt-1" onClick={() => setStep("smtp")}>
                          <Mail className="h-3.5 w-3.5" /> Set up SMTP now
                        </Button>
                      ) : null}
                    </div>
                  </div>
                </Alert>
              ) : null}

              {/* Protection & Windows Startup options (from screenshot) */}
              <div className="rounded-xl border border-border px-4 py-1">
                <SettingRow
                  title="Start agent with Windows"
                  description="Runs nexlock-agent.exe at sign-in for this Windows user."
                >
                  <Switch
                    checked={agent?.autostartEnabled ?? false}
                    onCheckedChange={toggleAutostart}
                    aria-label="Start agent with Windows"
                  />
                </SettingRow>
                <SettingRow
                  title="Elevated agent task (optional)"
                  description="Installs a highest-privilege Task Scheduler logon task and elevates the agent now so it can also stop elevated apps."
                >
                  {agent?.elevatedTaskInstalled ? (
                    <Button variant="secondary" size="sm" loading={protBusy} onClick={removeElevated}>
                      Remove task
                    </Button>
                  ) : (
                    <Button variant="secondary" size="sm" loading={protBusy} onClick={installElevated}>
                      <ShieldAlert className="h-4 w-4" /> Install elevated task
                    </Button>
                  )}
                </SettingRow>
                <SettingRow
                  title="Windows Guard Service (Auto-Recovery)"
                  badge={
                    agent?.guardServiceInstalled ? (
                      <Badge variant={agent.guardServiceRunning ? "success" : "warning"}>
                        {agent.guardServiceRunning ? "Running" : "Stopped"}
                      </Badge>
                    ) : undefined
                  }
                  description="Runs NEXLOCKGuard in the background as a Windows Service and automatically wakes and restarts the guard if stopped in Task Manager."
                >
                  {agent?.guardServiceInstalled ? (
                    <>
                      {!agent.guardServiceRunning ? (
                        <Button variant="primary" size="sm" loading={protBusy} onClick={startGuardService}>
                          <Play className="h-3.5 w-3.5" /> Start service
                        </Button>
                      ) : null}
                      <Button variant="secondary" size="sm" loading={protBusy} onClick={removeGuardService}>
                        Remove service
                      </Button>
                    </>
                  ) : (
                    <Button variant="secondary" size="sm" loading={protBusy} onClick={installGuardService}>
                      <ShieldCheck className="h-4 w-4" /> Install guard service
                    </Button>
                  )}
                </SettingRow>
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
                <SettingRow
                  title="Intruder photo capture (5 failed attempts)"
                  badge={intruderEnabled ? <Badge variant="success">On</Badge> : undefined}
                  description="Briefly boosts brightness, flashes the screen white for a fast snapshot, saves it encrypted locally, and emails it via SMTP if configured."
                >
                  <Switch
                    checked={intruderEnabled}
                    onCheckedChange={async (checked) => {
                      try {
                        await api.setIntruderCaptureOnboarding(checked);
                        setIntruderEnabled(checked);
                        toast.success(checked ? "Intruder photo capture enabled." : "Intruder photo capture disabled.");
                      } catch (e) {
                        toast.error(errorMessage(e));
                      }
                    }}
                    aria-label="Enable intruder photo capture"
                  />
                </SettingRow>
              </div>

              {newRecoveryCodes ? (
                <RecoveryCodesPanel
                  codes={newRecoveryCodes}
                  doneLabel="I saved these codes"
                  onDone={() => setNewRecoveryCodes(null)}
                />
              ) : null}

              {/* MFA */}
              <div className="rounded-xl border border-accent/30 bg-accent-soft/20 p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <Shield className="mt-0.5 h-4 w-4 text-accent" />
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium text-foreground">Google Authenticator (MFA)</span>
                        {!bootstrap.mfaEnabled ? <Badge variant="accent">Recommended</Badge> : null}
                      </div>
                      <div className="text-[12.5px] text-muted-foreground">
                        {bootstrap.mfaEnabled
                          ? "Time-based one-time codes are enabled."
                          : "Add a 6-digit code from Google Authenticator or another TOTP app."}
                      </div>
                    </div>
                  </div>
                  {bootstrap.mfaEnabled ? (
                    <span className="inline-flex shrink-0 items-center gap-1 text-[12px] font-medium text-success">
                      <Check className="h-3.5 w-3.5" /> Enabled
                    </span>
                  ) : (
                    <Button variant="primary" size="sm" onClick={() => setMfaSetupOpen((v) => !v)}>
                      {mfaSetupOpen ? "Close" : "Set up MFA"}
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
                    <span className="inline-flex shrink-0 items-center gap-1 text-[12px] font-medium text-success">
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
                    <span className="inline-flex shrink-0 items-center gap-1 text-[12px] font-medium text-success">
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
                    await loadProtection();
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
                  ["Email delivery (SMTP)", smtpReady],
                  ["Email verified", bootstrap.emailVerified],
                  ["Google Authenticator (MFA)", bootstrap.mfaEnabled],
                  ["PIN", bootstrap.pinEnabled],
                  ["Windows Hello", bootstrap.helloEnabled],
                  ["Start agent with Windows", agent?.autostartEnabled ?? false],
                  ["Elevated agent task", agent?.elevatedTaskInstalled ?? false],
                  ["Windows Guard Service", agent?.guardServiceRunning ?? false],
                  ["Intruder photo capture", intruderEnabled],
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
              {!smtpReady || !bootstrap.mfaEnabled ? (
                <Alert variant="warning">
                  Reminder: finish setting up{" "}
                  {!smtpReady ? "SMTP email alerts" : ""}
                  {!smtpReady && !bootstrap.mfaEnabled ? " and " : ""}
                  {!bootstrap.mfaEnabled ? "Google Authenticator (MFA)" : ""} from the dashboard so your account has
                  full recovery and intruder alert protection.
                </Alert>
              ) : null}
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
