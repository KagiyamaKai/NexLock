import * as React from "react";
import { ArrowLeft, CheckCircle2, KeyRound, Mail, Shield, ShieldCheck } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import type { RecoveryFlowState } from "@/lib/types";
import {
  Alert,
  Button,
  Card,
  CodeInput,
  Field,
  Input,
  PasswordInput,
  PasswordStrengthMeter,
  Tabs,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";

type Step = 1 | 2 | 3 | 4 | 5;

export function RecoveryScreen({
  onDone,
  initialFlow,
}: {
  onDone: () => void;
  initialFlow?: RecoveryFlowState | null;
}) {
  const [step, setStep] = React.useState<Step>(1);
  const [email, setEmail] = React.useState("");
  const [flow, setFlow] = React.useState<RecoveryFlowState | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);

  // Step 1/2 state
  const [code, setCode] = React.useState("");
  const [resendIn, setResendIn] = React.useState(0);

  React.useEffect(() => {
    if (resendIn <= 0) return;
    const t = setInterval(() => setResendIn((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(t);
  }, [resendIn]);

  // Deep-link entry: the email step was already verified by the shell.
  React.useEffect(() => {
    if (initialFlow) {
      setFlow(initialFlow);
      setEmail(initialFlow.email);
      setStep(initialFlow.mfaEnabled ? 3 : 4);
    }
  }, [initialFlow]);

  const start = async (isResend = false) => {
    setError(null);
    if (!email.trim()) {
      setError("Enter the email address of your NEXLOCK account.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.recoveryStart(email);
      setResendIn(result.resendInSeconds);
      setNotice(result.message);
      if (isResend) setCode("");
      setStep(2);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const verifyEmail = async () => {
    setError(null);
    if (code.length !== 6) {
      setError("Enter the 6-digit code from your email.");
      return;
    }
    setBusy(true);
    try {
      const state = await api.recoveryVerifyEmail(email, code);
      setFlow(state);
      setCode("");
      setStep(state.mfaEnabled ? 3 : 4);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  // Step 3: MFA
  const [mfaTab, setMfaTab] = React.useState<"totp" | "recovery">("totp");
  const [mfaCode, setMfaCode] = React.useState("");

  const verifyMfa = async () => {
    if (!flow) return;
    setError(null);
    if (mfaTab === "totp" && mfaCode.trim().length !== 6) {
      setError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    if (mfaTab === "recovery" && mfaCode.trim().length < 8) {
      setError("Enter one of your recovery codes (XXXX-XXXX-XXXX).");
      return;
    }
    setBusy(true);
    try {
      if (mfaTab === "totp") await api.recoveryVerifyTotp(flow.flowToken, mfaCode.trim());
      else await api.recoveryVerifyRecoveryCode(flow.flowToken, mfaCode.trim());
      setMfaCode("");
      setStep(4);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  // Step 4: new password
  const [password, setPassword] = React.useState("");
  const [confirm, setConfirm] = React.useState("");

  const complete = async () => {
    if (!flow) return;
    setError(null);
    if (!password || !confirm) {
      setError("Enter and confirm your new master password.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await api.recoveryComplete(flow.flowToken, password, confirm);
      setPassword("");
      setConfirm("");
      setStep(5);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    if (flow) await api.recoveryCancel(flow.flowToken).catch(() => undefined);
    onDone();
  };

  const steps = ["Email", "Code", "Authenticator", "New password", "Done"];

  return (
    <div className="h-full w-full overflow-y-auto bg-background">
      <div className="mx-auto flex min-h-full w-full max-w-[480px] flex-col justify-center px-6 py-10">
        <div className="mb-5 flex flex-col items-center text-center">
          <LogoMark className="h-10 w-10" />
          <div className="mt-2 text-[16px] font-semibold text-foreground">Recover your account</div>
          <div className="mt-0.5 text-[12.5px] text-muted-foreground">
            Verify your email and authenticator, then choose a new master password
          </div>
        </div>

        <div className="mb-4 flex items-center justify-center gap-1">
          {steps.map((label, i) => (
            <div key={label} className="flex items-center gap-1">
              <div
                className={`h-1.5 w-7 rounded-full ${
                  i + 1 < step ? "bg-success" : i + 1 === step ? "bg-accent" : "bg-border"
                }`}
                title={label}
              />
            </div>
          ))}
        </div>

        <Card className="p-5">
          {error ? <Alert className="mb-4">{error}</Alert> : null}

          {step === 1 ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent-soft text-accent">
                  <Mail className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-[15px] font-semibold text-foreground">Enter your email</h2>
                  <p className="text-[12.5px] text-muted-foreground">We will send a 6-digit recovery code.</p>
                </div>
              </div>
              <Field label="Registered email address">
                <Input
                  type="email"
                  autoFocus
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && start()}
                />
              </Field>
              <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={() => start()}>
                Send recovery code
              </Button>
              <Button variant="ghost" className="w-full" onClick={onDone}>
                <ArrowLeft className="h-4 w-4" /> Back to unlock
              </Button>
            </div>
          ) : null}

          {step === 2 ? (
            <div className="space-y-4">
              <div>
                <h2 className="text-[15px] font-semibold text-foreground">Check your email</h2>
                <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                  Enter the 6-digit code sent to <span className="font-medium text-foreground">{email}</span>
                </p>
              </div>
              {notice ? <Alert variant="info">{notice}</Alert> : null}
              <div className="flex justify-center py-1">
                <CodeInput value={code} onChange={setCode} autoFocus onEnter={verifyEmail} disabled={busy} />
              </div>
              <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={verifyEmail}>
                Verify code
              </Button>
              <div className="flex items-center justify-between">
                <Button variant="ghost" size="sm" disabled={resendIn > 0 || busy} onClick={() => start(true)}>
                  {resendIn > 0 ? `Resend code (${resendIn}s)` : "Resend code"}
                </Button>
                <Button variant="ghost" size="sm" onClick={cancel}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : null}

          {step === 3 ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent-soft text-accent">
                  <Shield className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-[15px] font-semibold text-foreground">Verify your authenticator</h2>
                  <p className="text-[12.5px] text-muted-foreground">
                    Google Authenticator is still enabled. Confirm a code, or use a recovery code if you lost your
                    authenticator.
                  </p>
                </div>
              </div>
              <Tabs
                value={mfaTab}
                onValueChange={(v) => {
                  setMfaTab(v as "totp" | "recovery");
                  setMfaCode("");
                  setError(null);
                }}
              >
                <TabsList className="w-full">
                  <TabsTrigger value="totp" className="flex-1 justify-center">
                    Authenticator code
                  </TabsTrigger>
                  <TabsTrigger value="recovery" className="flex-1 justify-center">
                    Use a recovery code
                  </TabsTrigger>
                </TabsList>
              </Tabs>
              {mfaTab === "totp" ? (
                <div className="flex justify-center py-1">
                  <CodeInput value={mfaCode} onChange={setMfaCode} autoFocus onEnter={verifyMfa} disabled={busy} />
                </div>
              ) : (
                <Field label="Recovery code" hint="Format: XXXX-XXXX-XXXX. Each code works once.">
                  <Input
                    autoFocus
                    placeholder="XXXX-XXXX-XXXX"
                    className="font-mono tracking-wider uppercase"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.toUpperCase().slice(0, 14))}
                    onKeyDown={(e) => e.key === "Enter" && verifyMfa()}
                  />
                </Field>
              )}
              <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={verifyMfa}>
                Verify
              </Button>
              <Button variant="ghost" className="w-full" onClick={cancel}>
                Cancel recovery
              </Button>
            </div>
          ) : null}

          {step === 4 ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent-soft text-accent">
                  <KeyRound className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-[15px] font-semibold text-foreground">Choose a new master password</h2>
                  <p className="text-[12.5px] text-muted-foreground">
                    All sessions will be revoked. Your PIN, authenticator, and recovery codes stay as they are.
                  </p>
                </div>
              </div>
              <Field label="New master password">
                <PasswordInput
                  autoFocus
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <PasswordStrengthMeter password={password} />
              </Field>
              <Field label="Confirm new password" error={confirm && confirm !== password ? "Passwords do not match." : null}>
                <PasswordInput
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && complete()}
                />
              </Field>
              <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={complete}>
                Set new password
              </Button>
            </div>
          ) : null}

          {step === 5 ? (
            <div className="space-y-4">
              <div className="flex flex-col items-center text-center">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-success/10 text-success">
                  <CheckCircle2 className="h-5 w-5" />
                </div>
                <h2 className="mt-3 text-[16px] font-semibold text-foreground">Password changed</h2>
                <p className="mt-1 text-[12.5px] text-muted-foreground">
                  Your master password was reset and all previous sessions were revoked. Sign in with your new
                  password.
                </p>
              </div>
              <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-muted px-3 py-2 text-[12px] text-muted-foreground">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                Google Authenticator and recovery codes were not disabled by this recovery.
              </div>
              <Button variant="primary" size="lg" className="w-full" onClick={onDone}>
                Sign in
              </Button>
            </div>
          ) : null}
        </Card>
      </div>
    </div>
  );
}
