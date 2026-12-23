import * as React from "react";
import { Mail, ShieldAlert, Trash2 } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import { applyTheme } from "@/lib/theme";
import type { UninstallAuthInfo } from "@/lib/types";
import { formatLockout, methodLabel } from "@/lib/utils";
import { Alert, Button, Field, Input, PageSpinner, PasswordInput, Tabs, TabsList, TabsTrigger } from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";

export function UninstallAuth() {
  const [info, setInfo] = React.useState<UninstallAuthInfo | null>(null);
  const [method, setMethod] = React.useState("password");
  const [credential, setCredential] = React.useState("");
  const [useRecoveryCode, setUseRecoveryCode] = React.useState(false);
  const [totp, setTotp] = React.useState("");
  const [recoveryCode, setRecoveryCode] = React.useState("");
  const [emailCode, setEmailCode] = React.useState("");
  const [sendingEmail, setSendingEmail] = React.useState(false);
  const [emailSentMsg, setEmailSentMsg] = React.useState<string | null>(null);
  const [resendIn, setResendIn] = React.useState(0);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [lockout, setLockout] = React.useState(0);
  const credRef = React.useRef<HTMLInputElement>(null);
  const focusCred = () => {
    requestAnimationFrame(() => credRef.current?.focus());
  };

  const syncLockout = React.useCallback(async () => {
    try {
      const secs = await api.lockoutStatus();
      setLockout(secs > 0 ? secs : 0);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    let cancelled = false;
    api
      .bootstrap()
      .then((b) => {
        if (!cancelled) applyTheme(b.publicSettings);
      })
      .catch(() => undefined);
    api
      .uninstallAuthInfo()
      .then((data) => {
        if (cancelled) return;
        setInfo(data);
        if (!data.hasAccount) {
          void api.uninstallVerify("password", "");
        }
      })
      .catch((e) => {
        if (!cancelled) setError(errorMessage(e));
      });
    void syncLockout();
    return () => {
      cancelled = true;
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

  React.useEffect(() => {
    if (resendIn <= 0) return;
    const t = setInterval(() => setResendIn((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(t);
  }, [resendIn > 0]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!info) {
    return (
      <div className="flex h-full w-full items-center justify-center bg-background p-4">
        <PageSpinner />
      </div>
    );
  }

  const methods = ["password"];
  if (info.pinEnabled) methods.push("pin");
  if (info.helloEnabled && info.helloAvailable) methods.push("hello");
  const locked = lockout > 0;

  const sendEmail = async () => {
    setError(null);
    setEmailSentMsg(null);
    setSendingEmail(true);
    try {
      const res = await api.uninstallSendEmailCode();
      if (res.emailSent) {
        setEmailSentMsg(`Verification code sent to ${info.email ?? "your email"}.`);
        setResendIn(res.resendInSeconds || 60);
      } else {
        setError(res.sendError ?? "Could not send verification email.");
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSendingEmail(false);
    }
  };

  const submit = async () => {
    if (locked) return;
    setError(null);
    if (method !== "hello" && !credential.trim()) {
      setError(method === "pin" ? "Enter your PIN." : "Enter your master password.");
      return;
    }
    if (info.mfaEnabled) {
      if (useRecoveryCode && !recoveryCode.trim()) {
        setError("Enter a single-use recovery code.");
        return;
      }
      if (!useRecoveryCode && totp.trim().length !== 6) {
        setError("Enter the 6-digit code from Google Authenticator.");
        return;
      }
    }
    if (info.emailRequired && emailCode.trim().length !== 6) {
      setError("Enter the 6-digit code sent to your email.");
      return;
    }
    setBusy(true);
    try {
      await api.uninstallVerify(
        method,
        method === "hello" ? "hello" : credential,
        info.mfaEnabled && !useRecoveryCode ? totp.trim() : null,
        info.mfaEnabled && useRecoveryCode ? recoveryCode.trim() : null,
        info.emailRequired ? emailCode.trim() : null,
      );
    } catch (e) {
      setError(errorMessage(e));
      await syncLockout();
      setBusy(false);
      focusCred();
    }
  };

  const cancel = () => {
    void api.uninstallCancel();
  };

  return (
    <div className="flex h-full w-full flex-col bg-background p-4">
      <div className="flex items-start gap-3">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-danger/10 text-danger">
          <Trash2 className="h-5 w-5" />
        </div>
        <div className="min-w-0 flex-1">
          <h1 className="text-[15px] font-semibold text-foreground">Verify to uninstall NEXLOCK</h1>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            {info.email ? `Confirm identity for ${info.email}` : "Confirm your identity to continue uninstalling."}
          </p>
        </div>
        <LogoMark className="h-6 w-6 shrink-0 opacity-80" />
      </div>

      <div className="mt-3 flex-1 space-y-2.5 overflow-y-auto pr-0.5">
        {locked ? (
          <Alert variant="warning">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              Too many failed attempts. Try again in{" "}
              <span className="font-mono tabular-nums">{formatLockout(lockout)}</span>.
            </span>
          </Alert>
        ) : null}
        {error && !locked ? <Alert>{error}</Alert> : null}
        {emailSentMsg ? <Alert variant="success">{emailSentMsg}</Alert> : null}

        {methods.length > 1 ? (
          <Tabs
            value={method}
            onValueChange={(v) => {
              setMethod(v);
              setError(null);
            }}
          >
            <TabsList className="w-full">
              {methods.map((m) => (
                <TabsTrigger key={m} value={m} className="flex-1 justify-center">
                  {methodLabel(m)}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        ) : null}

        {method === "hello" ? (
          <p className="text-[12px] text-muted-foreground">
            Click Verify & uninstall to confirm with Windows Hello.
          </p>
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
              onKeyDown={(e) => e.key === "Enter" && !busy && void submit()}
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
              onKeyDown={(e) => e.key === "Enter" && !busy && void submit()}
            />
          </Field>
        )}

        {info.mfaEnabled ? (
          <div className="space-y-1.5">
            {useRecoveryCode ? (
              <Field label="Recovery code">
                <Input
                  placeholder="XXXX-XXXX-XXXX"
                  disabled={locked || busy}
                  className="font-mono uppercase"
                  value={recoveryCode}
                  onChange={(e) => setRecoveryCode(e.target.value.slice(0, 20))}
                  onKeyDown={(e) => e.key === "Enter" && void submit()}
                />
              </Field>
            ) : (
              <Field label="Google Authenticator code">
                <Input
                  inputMode="numeric"
                  placeholder="6-digit code"
                  disabled={locked || busy}
                  className="font-mono tracking-[0.25em] max-w-[170px]"
                  value={totp}
                  onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  onKeyDown={(e) => e.key === "Enter" && void submit()}
                />
              </Field>
            )}
            <button
              type="button"
              onClick={() => {
                setUseRecoveryCode((v) => !v);
                setError(null);
              }}
              className="text-[11.5px] font-medium text-accent hover:underline"
            >
              {useRecoveryCode ? "Use Google Authenticator code instead" : "Use a recovery code instead"}
            </button>
          </div>
        ) : null}

        {info.emailRequired ? (
          <Field label="Email verification code">
            <div className="flex items-center gap-2">
              <Input
                inputMode="numeric"
                placeholder="6-digit code"
                disabled={locked || busy}
                className="font-mono tracking-[0.25em]"
                value={emailCode}
                onChange={(e) => setEmailCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                onKeyDown={(e) => e.key === "Enter" && void submit()}
              />
              <Button
                variant="secondary"
                size="sm"
                loading={sendingEmail}
                disabled={locked || busy || resendIn > 0}
                onClick={() => void sendEmail()}
                className="shrink-0"
              >
                <Mail className="h-3.5 w-3.5" />
                {resendIn > 0 ? `${resendIn}s` : "Send code"}
              </Button>
            </div>
          </Field>
        ) : null}

        <p className="text-[11.5px] leading-relaxed text-muted-foreground">
          Your local database and settings in <span className="font-mono">%LOCALAPPDATA%\NEXLOCK</span> are preserved.
        </p>
      </div>

      <div className="mt-3 flex items-center justify-end gap-2">
        <Button variant="secondary" onClick={cancel} disabled={busy}>
          Cancel
        </Button>
        <Button
          variant="destructive"
          loading={busy}
          disabled={locked}
          onClick={() => void submit()}
        >
          Verify & uninstall
        </Button>
      </div>
    </div>
  );
}
