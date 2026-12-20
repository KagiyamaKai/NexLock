import * as React from "react";
import { KeyRound, ShieldCheck } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import type { BootstrapState, LoginResult } from "@/lib/types";
import { methodLabel } from "@/lib/utils";
import { Alert, Button, Field, Input, PasswordInput, Tabs, TabsList, TabsTrigger } from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";

export function UnlockScreen({
  bootstrap,
  onUnlocked,
  onVerifyEmail,
  onRecovery,
}: {
  bootstrap: BootstrapState;
  onUnlocked: (result: LoginResult) => Promise<void> | void;
  onVerifyEmail: () => void;
  onRecovery: () => void;
}) {
  const methods = ["password"];
  if (bootstrap.pinEnabled) methods.push("pin");
  if (bootstrap.helloEnabled && bootstrap.helloAvailable) methods.push("hello");

  const [method, setMethod] = React.useState("password");
  const [credential, setCredential] = React.useState("");
  const [totp, setTotp] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const needsTotp = bootstrap.mfaRequiredForUnlock;

  const submit = async (overrideMethod?: string, overrideCredential?: string) => {
    const m = overrideMethod ?? method;
    const c = overrideCredential ?? credential;
    setError(null);
    if (m !== "hello" && !c.trim()) {
      setError(m === "pin" ? "Enter your PIN." : "Enter your master password.");
      return;
    }
    if (needsTotp && totp.trim().length !== 6) {
      setError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.login(m, m === "hello" ? "hello" : c, needsTotp ? totp.trim() : null);
      setCredential("");
      setTotp("");
      await onUnlocked(result);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const onTabChange = (v: string) => {
    setMethod(v);
    setError(null);
    if (v === "hello" && !needsTotp) {
      void submit("hello", "hello");
    }
  };

  return (
    <div className="flex h-full w-full items-center justify-center bg-background p-6">
      <div className="w-full max-w-[400px]">
        <div className="mb-5 flex flex-col items-center text-center">
          <LogoMark className="h-11 w-11" />
          <div className="mt-2 text-[17px] font-semibold tracking-[0.1em] text-foreground">NEXLOCK</div>
          <div className="mt-1 text-[13px] text-muted-foreground">Unlock your account to manage protection</div>
        </div>

        <div className="rounded-xl border border-border bg-surface p-5">
          <div className="mb-4 flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-soft text-accent">
              <KeyRound className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-[13.5px] font-medium text-foreground">{bootstrap.email ?? "Local account"}</div>
              <div className="text-[12px] text-muted-foreground">Local account on this computer</div>
            </div>
          </div>

          {!bootstrap.emailVerified ? (
            <Alert variant="warning" className="mb-4">
              Your email address is not verified yet.{" "}
              <button type="button" className="underline font-medium" onClick={onVerifyEmail}>
                Verify it now
              </button>
            </Alert>
          ) : null}

          {methods.length > 1 ? (
            <Tabs value={method} onValueChange={onTabChange} className="mb-4">
              <TabsList className="w-full">
                {methods.map((m) => (
                  <TabsTrigger key={m} value={m} className="flex-1 justify-center">
                    {methodLabel(m)}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
          ) : null}

          <div className="space-y-3.5">
            {error ? <Alert>{error}</Alert> : null}
            {method === "hello" ? (
              <Alert variant="info">
                Windows Hello will ask for your PIN, fingerprint, or face. Nothing is sent to NEXLOCK.
              </Alert>
            ) : method === "pin" ? (
              <Field label="PIN">
                <Input
                  type="password"
                  inputMode="numeric"
                  autoFocus
                  value={credential}
                  onChange={(e) => setCredential(e.target.value.replace(/\D/g, "").slice(0, 12))}
                  onKeyDown={(e) => e.key === "Enter" && submit()}
                />
              </Field>
            ) : (
              <Field label="Master password">
                <PasswordInput
                  autoFocus
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && submit()}
                />
              </Field>
            )}

            {needsTotp ? (
              <Field label="Google Authenticator code" hint="Required for unlock because of your security settings.">
                <Input
                  inputMode="numeric"
                  placeholder="6-digit code"
                  className="font-mono tracking-[0.3em] max-w-[180px]"
                  value={totp}
                  onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  onKeyDown={(e) => e.key === "Enter" && submit()}
                />
              </Field>
            ) : null}

            <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={() => submit()}>
              {method === "hello" ? "Verify with Windows Hello" : "Unlock"}
            </Button>
          </div>

          <div className="mt-4 flex items-center justify-between text-[12.5px]">
            <button
              type="button"
              onClick={onRecovery}
              disabled={!bootstrap.recoveryFlowAvailable}
              title={
                bootstrap.recoveryFlowAvailable
                  ? undefined
                  : "Password recovery needs a configured email server (Settings > Email & SMTP)."
              }
              className="font-medium text-accent hover:underline disabled:text-muted-foreground disabled:no-underline disabled:cursor-not-allowed"
            >
              Forgot password?
            </button>
            <span className="inline-flex items-center gap-1 text-muted-foreground">
              <ShieldCheck className="h-3.5 w-3.5" /> Works offline
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
