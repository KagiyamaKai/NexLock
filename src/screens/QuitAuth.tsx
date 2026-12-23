import * as React from "react";
import { Power, ShieldAlert } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import { applyTheme } from "@/lib/theme";
import type { UninstallAuthInfo } from "@/lib/types";
import { formatLockout, methodLabel } from "@/lib/utils";
import { Alert, Button, Field, Input, PageSpinner, PasswordInput, Tabs, TabsList, TabsTrigger } from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";

export function QuitAuth() {
  const [info, setInfo] = React.useState<UninstallAuthInfo | null>(null);
  const [method, setMethod] = React.useState("password");
  const [credential, setCredential] = React.useState("");
  const [useRecoveryCode, setUseRecoveryCode] = React.useState(false);
  const [totp, setTotp] = React.useState("");
  const [recoveryCode, setRecoveryCode] = React.useState("");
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
          void api.quitVerify("password", "");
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
    setBusy(true);
    try {
      await api.quitVerify(
        method,
        method === "hello" ? "hello" : credential,
        info.mfaEnabled && !useRecoveryCode ? totp.trim() : null,
        info.mfaEnabled && useRecoveryCode ? recoveryCode.trim() : null,
      );
    } catch (e) {
      setError(errorMessage(e));
      await syncLockout();
      setBusy(false);
      focusCred();
    }
  };

  const cancel = () => {
    void api.quitCancel();
  };

  return (
    <div className="flex h-full w-full flex-col bg-background p-4">
      <div className="flex items-start gap-3">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-warning/10 text-warning">
          <Power className="h-5 w-5" />
        </div>
        <div className="min-w-0 flex-1">
          <h1 className="text-[15px] font-semibold text-foreground">Verify to quit NEXLOCK</h1>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            {info.email ? `Confirm identity for ${info.email}` : "Confirm your identity to stop NEXLOCK."}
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
            Click Verify &amp; quit to confirm with Windows Hello.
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
          useRecoveryCode ? (
            <Field label="Recovery code" hint="Consumes one single-use recovery code.">
              <Input
                placeholder="XXXX-XXXX-XXXX"
                className="font-mono uppercase"
                disabled={locked}
                readOnly={busy}
                value={recoveryCode}
                onChange={(e) => setRecoveryCode(e.target.value.slice(0, 20))}
                onKeyDown={(e) => e.key === "Enter" && !busy && void submit()}
              />
            </Field>
          ) : (
            <Field label="Google Authenticator code">
              <Input
                inputMode="numeric"
                placeholder="6-digit code"
                className="font-mono tracking-[0.25em]"
                disabled={locked}
                readOnly={busy}
                value={totp}
                onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                onKeyDown={(e) => e.key === "Enter" && !busy && void submit()}
              />
            </Field>
          )
        ) : null}

        {info.mfaEnabled ? (
          <button
            type="button"
            className="text-[12px] font-medium text-accent hover:underline"
            onClick={() => {
              setUseRecoveryCode((v) => !v);
              setError(null);
            }}
          >
            {useRecoveryCode ? "Use Google Authenticator code instead" : "Use a recovery code instead"}
          </button>
        ) : null}
      </div>

      <div className="mt-3 flex items-center justify-end gap-2 border-t border-border pt-3">
        <Button variant="secondary" disabled={busy} onClick={cancel}>
          Cancel
        </Button>
        <Button variant="destructive" loading={busy} disabled={locked} onClick={() => void submit()}>
          Verify &amp; quit
        </Button>
      </div>
    </div>
  );
}
