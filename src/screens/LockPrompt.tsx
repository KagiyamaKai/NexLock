import * as React from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { AppWindow, Lock, ShieldAlert } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import { applyTheme, systemPrefersDark } from "@/lib/theme";
import type { LockPromptInfo, PublicSettings } from "@/lib/types";
import { formatLockout, methodLabel } from "@/lib/utils";
import { Alert, Button, Field, Input, PasswordInput, Tabs, TabsList, TabsTrigger } from "@/components/ui";
import { LogoMark } from "@/components/Sidebar";

export function LockPrompt() {
  const [prompt, setPrompt] = React.useState<LockPromptInfo | null>(null);
  const [gone, setGone] = React.useState(false);
  const [icon, setIcon] = React.useState<string | null>(null);
  const [method, setMethod] = React.useState("password");
  const [credential, setCredential] = React.useState("");
  const [totp, setTotp] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [lockout, setLockout] = React.useState(0);
  const [mfaEnabled, setMfaEnabled] = React.useState(false);
  const [showReset, setShowReset] = React.useState(false);
  const [resetCode, setResetCode] = React.useState("");
  const [resetBusy, setResetBusy] = React.useState(false);
  const [resetError, setResetError] = React.useState<string | null>(null);
  const hadPrompt = React.useRef(false);
  const previewSettings = React.useRef<PublicSettings | null>(null);
  const credRef = React.useRef<HTMLInputElement>(null);
  const focusCred = () => {
    requestAnimationFrame(() => credRef.current?.focus());
  };

  // Apply the persisted theme while the prompt window is shown.
  React.useEffect(() => {
    let cancelled = false;
    api
      .bootstrap()
      .then((b) => {
        if (cancelled) return;
        previewSettings.current = b.publicSettings;
        setMfaEnabled(b.mfaEnabled);
        applyTheme(b.publicSettings);
      })
      .catch(() => undefined);
    let mq: MediaQueryList | null = null;
    const onScheme = () => {
      const ps = previewSettings.current;
      if (ps && ps.theme === "system") applyTheme({ ...ps, theme: systemPrefersDark() ? "dark" : "light" });
    };
    try {
      mq = window.matchMedia("(prefers-color-scheme: dark)");
      mq.addEventListener("change", onScheme);
    } catch {
      // ignore
    }
    return () => {
      cancelled = true;
      try {
        mq?.removeEventListener("change", onScheme);
      } catch {
        // ignore
      }
    };
  }, []);

  React.useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const p = await api.agentGetPending();
        if (cancelled) return;
        if (p) {
          hadPrompt.current = true;
          setPrompt((prev) => {
            if (prev?.requestId !== p.requestId) {
              setMethod(p.methods[0] ?? "password");
              setCredential("");
              setTotp("");
              setError(null);
              setLockout(p.lockedOutSeconds);
            }
            return p;
          });
          setGone(false);
        } else if (hadPrompt.current) {
          setGone(true);
        }
      } catch {
        // Agent momentarily unavailable: keep the window open and retry.
      }
    };
    void poll();
    const t = setInterval(poll, 700);
    return () => {
      cancelled = true;
      clearInterval(t);
    };
  }, []);

  React.useEffect(() => {
    if (!prompt?.appId) {
      setIcon(null);
      return;
    }
    let cancelled = false;
    setIcon(null);
    api
      .appIconData(prompt.appId)
      .then((d) => {
        if (!cancelled) setIcon(d);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [prompt?.appId]);

  React.useEffect(() => {
    if (lockout <= 0) return;
    const t = setInterval(() => setLockout((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(t);
  }, [lockout > 0]); // eslint-disable-line react-hooks/exhaustive-deps

  const closeWindow = () => {
    getCurrentWindow().close().catch(() => window.close());
  };

  // Prompt dismissed or expired on the agent side.
  React.useEffect(() => {
    if (gone) closeWindow();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gone]);

  if (!prompt) {
    return (
      <div className="flex h-full w-full flex-col items-center justify-center gap-3 bg-background p-6 text-center">
        <LogoMark className="h-9 w-9" />
        <div className="text-[13px] text-muted-foreground">Waiting for the protection agent...</div>
        <Button variant="ghost" size="sm" onClick={closeWindow}>
          Close
        </Button>
      </div>
    );
  }

  const locked = lockout > 0;
  const methods = prompt.methods.length > 0 ? prompt.methods : ["password"];
  const mfaRequired = prompt.mfaRequired;

  const submit = async (overrideMethod?: string) => {
    const m = overrideMethod ?? method;
    const c = overrideMethod === "hello" ? "hello" : credential;
    setError(null);
    if (m !== "hello" && !c.trim()) {
      setError(m === "pin" ? "Enter your PIN." : "Enter your master password.");
      return;
    }
    if (mfaRequired && totp.trim().length !== 6) {
      setError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.agentSubmitUnlock(
        prompt.requestId,
        m,
        m === "hello" ? "hello" : c,
        mfaRequired ? totp.trim() : null,
      );
      if (result.ok) {
        setCredential("");
        setTotp("");
        closeWindow();
        return;
      }
      if (result.lockedOutSeconds && result.lockedOutSeconds > 0) setLockout(result.lockedOutSeconds);
      setError(
        result.remainingAttempts != null && result.remainingAttempts > 0 && !result.lockedOutSeconds
          ? `${result.message}`
          : result.message,
      );
      setCredential("");
      if (!result.lockedOutSeconds) focusCred();
    } catch (e) {
      setError(errorMessage(e));
      focusCred();
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    try {
      await api.agentDismissPrompt(prompt.requestId);
    } catch {
      // ignore
    }
    closeWindow();
  };

  const onTabChange = (v: string) => {
    setMethod(v);
    setError(null);
    if (v === "hello" && !mfaRequired && !locked) void submit("hello");
    else focusCred();
  };

  const submitResetLockout = async () => {
    setResetError(null);
    if (resetCode.trim().length !== 6) {
      setResetError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    setResetBusy(true);
    try {
      await api.resetLockout("totp", resetCode.trim());
      setLockout(0);
      setShowReset(false);
      setResetCode("");
      setError(null);
    } catch (e) {
      setResetError(errorMessage(e));
    } finally {
      setResetBusy(false);
    }
  };

  return (
    <div className="flex h-full w-full flex-col bg-background p-4">
      <div className="flex items-start gap-3">
        {icon ? (
          <img src={icon} alt="" className="h-11 w-11 rounded-lg object-contain shrink-0" draggable={false} />
        ) : (
          <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-border bg-surface text-muted-foreground shrink-0">
            <AppWindow className="h-5 w-5" />
          </div>
        )}
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-accent shrink-0" />
            <h1 className="truncate text-[15px] font-semibold text-foreground">{prompt.appName} is locked</h1>
          </div>
          <p className="mt-0.5 text-[12.5px] text-muted-foreground">
            Authenticate to open this application. NEXLOCK closed it to protect it.
          </p>
        </div>
        <LogoMark className="h-6 w-6 shrink-0 opacity-80" />
      </div>

      <div className="mt-3 flex-1 space-y-2.5 overflow-y-auto">
        {locked ? (
          <Alert variant="warning">
            <div className="space-y-2">
              <span className="inline-flex items-center gap-1.5 font-medium">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                Too many failed attempts. Try again in{" "}
                <span className="font-mono tabular-nums">{formatLockout(lockout)}</span>.
              </span>
              {mfaEnabled ? (
                !showReset ? (
                  <div>
                    <button
                      type="button"
                      onClick={() => {
                        setShowReset(true);
                        setResetError(null);
                      }}
                      className="text-[11.5px] font-medium text-accent underline hover:opacity-80"
                    >
                      Reset timer with Google Authenticator
                    </button>
                  </div>
                ) : (
                  <div className="space-y-2 rounded-lg border border-border bg-surface p-2.5 text-foreground">
                    {resetError ? <Alert>{resetError}</Alert> : null}
                    <div className="flex items-center gap-2">
                      <Input
                        inputMode="numeric"
                        autoFocus
                        placeholder="6-digit code"
                        className="font-mono tracking-[0.25em] h-8"
                        value={resetCode}
                        onChange={(e) => setResetCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                        onKeyDown={(e) => e.key === "Enter" && void submitResetLockout()}
                      />
                      <Button
                        variant="primary"
                        size="sm"
                        loading={resetBusy}
                        onClick={() => void submitResetLockout()}
                      >
                        Reset
                      </Button>
                    </div>
                  </div>
                )
              ) : null}
            </div>
          </Alert>
        ) : null}
        {error && !locked ? <Alert>{error}</Alert> : null}

        {methods.length > 1 ? (
          <Tabs value={method} onValueChange={onTabChange}>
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
          <p className="text-[12.5px] text-muted-foreground">
            Choose Unlock to verify with Windows Hello.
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

        {mfaRequired ? (
          <Field label="Google Authenticator code">
            <Input
              inputMode="numeric"
              placeholder="6-digit code"
              disabled={locked}
              readOnly={busy}
              className="font-mono tracking-[0.3em] max-w-[170px]"
              value={totp}
              onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
              onKeyDown={(e) => e.key === "Enter" && !busy && submit()}
            />
          </Field>
        ) : null}
      </div>

      <div className="mt-3 flex items-center justify-end gap-2">
        <Button variant="secondary" onClick={cancel} disabled={busy}>
          Cancel
        </Button>
        <Button
          variant="primary"
          loading={busy}
          disabled={locked}
          onClick={() => submit()}
          className="min-w-[92px]"
        >
          Unlock
        </Button>
      </div>
    </div>
  );
}
