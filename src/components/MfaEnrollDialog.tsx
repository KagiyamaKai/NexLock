import * as React from "react";
import { ShieldCheck } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import type { MfaEnrollment } from "@/lib/types";
import { Alert, Button, CodeInput, CopyButton, Dialog } from "./ui";
import { RecoveryCodesPanel } from "./RecoveryCodes";

export function MfaEnrollDialog({
  open,
  enrollment,
  onOpenChange,
  onConfirmed,
}: {
  open: boolean;
  enrollment: MfaEnrollment | null;
  onOpenChange: (open: boolean) => void;
  onConfirmed: (replaced: boolean) => Promise<void> | void;
}) {
  const [code, setCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [codes, setCodes] = React.useState<string[] | null>(null);

  React.useEffect(() => {
    if (open) {
      setCode("");
      setError(null);
      setCodes(null);
    }
  }, [open, enrollment?.secret]);

  const cancel = async () => {
    await api.mfaCancelEnrollment().catch(() => undefined);
    onOpenChange(false);
  };

  const confirm = async () => {
    setError(null);
    if (code.length !== 6) {
      setError("Enter the 6-digit code shown in Google Authenticator.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.mfaConfirmEnrollment(code);
      if (result.recoveryCodes && result.recoveryCodes.length > 0) {
        setCodes(result.recoveryCodes);
      } else {
        await onConfirmed(result.replaced);
        onOpenChange(false);
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) void cancel();
      }}
      title={codes ? "Recovery codes" : "Set up Google Authenticator"}
      description={
        codes
          ? undefined
          : "Scan the QR code with Google Authenticator (or another TOTP app), then enter the 6-digit code it shows."
      }
      className="max-w-[520px]"
      footer={
        codes ? undefined : (
          <>
            <Button variant="secondary" onClick={cancel} disabled={busy}>
              Cancel
            </Button>
            <Button variant="primary" loading={busy} onClick={confirm}>
              Verify and enable
            </Button>
          </>
        )
      }
    >
      {codes ? (
        <RecoveryCodesPanel
          codes={codes}
          doneLabel="I saved these codes"
          onDone={async () => {
            await onConfirmed(false);
            onOpenChange(false);
          }}
        />
      ) : enrollment ? (
        <div className="space-y-4">
          {error ? <Alert>{error}</Alert> : null}
          <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
            <div
              className="h-[196px] w-[196px] shrink-0 rounded-lg border border-border bg-white p-2 [&>svg]:h-full [&>svg]:w-full"
              dangerouslySetInnerHTML={{ __html: enrollment.qrSvg }}
            />
            <div className="min-w-0 flex-1 space-y-2.5">
              <div>
                <div className="text-[12px] font-medium text-muted-foreground">Account</div>
                <div className="text-[13.5px] text-foreground break-all" data-selectable>
                  {enrollment.account}
                </div>
              </div>
              <div>
                <div className="text-[12px] font-medium text-muted-foreground">Manual setup key</div>
                <div className="mt-1 flex items-center gap-1 rounded-lg border border-border bg-surface-muted px-2.5 py-1.5">
                  <code className="flex-1 break-all font-mono text-[12px] text-foreground" data-selectable>
                    {enrollment.secret}
                  </code>
                  <CopyButton value={enrollment.secret} label="" />
                </div>
              </div>
              <div>
                <div className="text-[12px] font-medium text-muted-foreground mb-1.5">6-digit code</div>
                <CodeInput value={code} onChange={setCode} onEnter={confirm} autoFocus />
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
            <ShieldCheck className="h-3.5 w-3.5" /> The secret is encrypted locally and never leaves this computer.
          </div>
        </div>
      ) : (
        <div className="py-6 text-center text-[13px] text-muted-foreground">Preparing enrollment...</div>
      )}
    </Dialog>
  );
}
