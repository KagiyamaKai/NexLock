import * as React from "react";
import { KeyRound, ShieldAlert, ShieldCheck } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import type { BootstrapState, LoginResult } from "@/lib/types";
import { formatLockout, methodLabel } from "@/lib/utils";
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
  const [notice, setNotice] = React.useState<string | null>(null);
  const [lockout, setLockout] = React.useState(0);

  // Lockout timer reset with an independent factor (Google Authenticator / recovery code / Hello).
  const resetOptions: { key: "totp" | "recovery_code" | "hello"; label: string }[] = [];
  if (bootstrap.mfaEnabled) {
    resetOptions.push({ key: "totp", label: "Google Auth" });
    resetOptions.push({ key: "recovery_code", label: "Recovery code" });
  }
  if (bootstrap.helloEnabled && bootstrap.helloAvailable) {
    resetOptions.push({ key: "hello", label: "Windows Hello" });
  }
  const [showReset, setShowReset] = React.useState(false);
  const [resetMethod, setResetMethod] = React.useState<"totp" | "recovery_code" | "hello">(
    resetOptions[0]?.key ?? "totp",
  );
  const [resetCode, setResetCode] = React.useState("");
  const [resetBusy, setResetBusy] = React.useState(false);
  const [resetError, setResetError] = React.useState<string | null>(null);
  const credRef = React.useRef<HTMLInputElement>(null);
  const focusCred = () => {
    requestAnimationFrame(() => credRef.current?.focus());
  };

  const locked = lockout > 0;
  const needsTotp = bootstrap.mfaRequiredForUnlock;

  const syncLockout = React.useCallback(async () => {
    try {
      const secs = await api.lockoutStatus();
      setLockout(secs > 0 ? secs : 0);
      if (secs > 0) setError(null);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    void syncLockout();
    const onFocus = () => void syncLockout();
    const onVisibility = () => {
      if (document.visibilityState === "visible") void syncLockout();
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [syncLockout]);

  React.useEffect(() => {
    if (lockout <= 0) return;
    const t = setInterval(() => {
      setLockout((s) => {
        if (s <= 1) {
          void syncLockout();
          return 0;
        }
        return s - 1;
      });
    }, 1000);
    return () => clearInterval(t);
  }, [lockout > 0, syncLockout]); // eslint-disable-line react-hooks/exhaustive-deps

  const submitResetLockout = async (overrideMethod?: "totp" | "recovery_code" | "hello") => {
    const m = overrideMethod ?? resetMethod;
    setResetError(null);
    setNotice(null);
    if (m !== "hello" && !resetCode.trim()) {
      setResetError(
        m === "totp"
          ? "Enter the 6-digit code from Google Authenticator."
          : "Enter a single-use recovery code.",
      );
      return;
    }
    setResetBusy(true);
    try {
      await api.resetLockout(m, m === "hello" ? "hello" : resetCode.trim());
      setLockout(0);
      setShowReset(false);
      setResetCode("");
      setError(null);
      setNotice("Lockout timer reset. You can unlock now.");
    } catch (e) {
      setResetError(errorMessage(e));
    } finally {
      setResetBusy(false);
    }
  };

  const submit = async (overrideMethod?: string, overrideCredential?: string) => {
    if (locked) return;
    const m = overrideMethod ?? method;
    const c = overrideCredential ?? credential;
    setError(null);
    setNotice(null);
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
      await syncLockout();
      focusCred();
    } finally {
      setBusy(false);
    }
  };

  const onTabChange = (v: string) => {
    setMethod(v);
    setError(null);
    if (v === "hello" && !needsTotp && !locked) {
      void submit("hello", "hello");
    } else {
      focusCred();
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
            {locked ? (
              <Alert variant="warning">
                <div className="flex items-start gap-2">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                  <div className="min-w-0 flex-1 space-y-2">
                    <div>
                      Too many failed attempts. Try again in{" "}
                      <span className="font-mono font-semibold tabular-nums">{formatLockout(lockout)}</span>.
                    </div>
                    {resetOptions.length > 0 ? (
                      !showReset ? (
                        <button
                          type="button"
                          onClick={() => {
                            setShowReset(true);
                            setResetError(null);
                            setResetMethod(resetOptions[0].key);
                          }}
                          className="text-[12px] font-medium text-accent underline hover:opacity-80"
                        >
                          {bootstrap.mfaEnabled
                            ? "Reset timer with Google Authenticator"
                            : "Verify identity to reset timer"}
                        </button>
                      ) : (
                        <div className="space-y-2.5 rounded-lg border border-border bg-surface p-3 text-foreground">
                          {resetOptions.length > 1 ? (
                            <Tabs
                              value={resetMethod}
                              onValueChange={(v) => {
                                setResetMethod(v as "totp" | "recovery_code" | "hello");
                                setResetCode("");
                                setResetError(null);
                              }}
                            >
                              <TabsList className="w-full">
                                {resetOptions.map((opt) => (
                                  <TabsTrigger key={opt.key} value={opt.key} className="flex-1 justify-center text-[11.5px]">
                                    {opt.label}
                                  </TabsTrigger>
                                ))}
                              </TabsList>
                            </Tabs>
                          ) : null}
                          {resetError ? <Alert>{resetError}</Alert> : null}
                          {resetMethod === "hello" ? (
                            <p className="text-[12px] text-muted-foreground">
                              Confirm with Windows Hello to clear the lockout timer.
                            </p>
                          ) : resetMethod === "totp" ? (
                            <Field label="Google Authenticator code">
                              <Input
                                inputMode="numeric"
                                autoFocus
                                placeholder="6-digit code"
                                className="font-mono tracking-[0.25em]"
                                value={resetCode}
                                onChange={(e) => setResetCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                                onKeyDown={(e) => e.key === "Enter" && void submitResetLockout()}
                              />
                            </Field>
                          ) : (
                            <Field label="Recovery code" hint="Consumes one single-use recovery code.">
                              <Input
                                autoFocus
                                placeholder="XXXX-XXXX-XXXX"
                                className="font-mono uppercase"
                                value={resetCode}
                                onChange={(e) => setResetCode(e.target.value.slice(0, 20))}
                                onKeyDown={(e) => e.key === "Enter" && void submitResetLockout()}
                              />
                            </Field>
                          )}
                          <div className="flex items-center justify-end gap-2">
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={resetBusy}
                              onClick={() => {
                                setShowReset(false);
                                setResetError(null);
                                setResetCode("");
                              }}
                            >
                              Cancel
                            </Button>
                            <Button
                              variant="primary"
                              size="sm"
                              loading={resetBusy}
                              onClick={() => void submitResetLockout()}
                            >
                              {resetMethod === "hello" ? "Verify & reset" : "Reset timer"}
                            </Button>
                          </div>
                        </div>
                      )
                    ) : (
                      <div className="text-[11.5px] opacity-85">
                        Enable Google Authenticator or Windows Hello after unlocking to reset lockouts without waiting.
                      </div>
                    )}
                  </div>
                </div>
              </Alert>
            ) : null}
            {notice && !locked ? <Alert variant="success">{notice}</Alert> : null}
            {error && !locked ? <Alert>{error}</Alert> : null}
            {method === "hello" ? (
              <Alert variant="info">
                Windows Hello will ask for your PIN, fingerprint, or face. Nothing is sent to NEXLOCK.
              </Alert>
            ) : method === "pin" ? (
              <Field label="PIN">
                <Input
                  ref={credRef}
                  type="password"
                  inputMode="numeric"
                  autoFocus
                  disabled={locked}
                  readOnly={busy}
                  value={credential}
                  onChange={(e) => setCredential(e.target.value.replace(/\D/g, "").slice(0, 12))}
                  onKeyDown={(e) => e.key === "Enter" && !busy && submit()}
                />
              </Field>
            ) : (
              <Field label="Master password">
                <PasswordInput
                  ref={credRef}
                  autoFocus
                  disabled={locked}
                  readOnly={busy}
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && !busy && submit()}
                />
              </Field>
            )}

            {needsTotp ? (
              <Field label="Google Authenticator code" hint="Required for unlock because of your security settings.">
                <Input
                  inputMode="numeric"
                  placeholder="6-digit code"
                  disabled={locked}
                  readOnly={busy}
                  className="font-mono tracking-[0.3em] max-w-[180px]"
                  value={totp}
                  onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  onKeyDown={(e) => e.key === "Enter" && !busy && submit()}
                />
              </Field>
            ) : null}

            <Button
              variant="primary"
              size="lg"
              className="w-full"
              loading={busy}
              disabled={locked}
              onClick={() => submit()}
            >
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
