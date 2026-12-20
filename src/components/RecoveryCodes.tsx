import * as React from "react";
import { Check, Copy, Download, Eye, EyeOff } from "lucide-react";
import { Alert, Button, Card } from "./ui";

export function RecoveryCodesPanel({
  codes,
  onDone,
  doneLabel = "I saved these codes",
}: {
  codes: string[];
  onDone: () => void;
  doneLabel?: string;
}) {
  const [revealed, setRevealed] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  const download = () => {
    const text = [
      "NEXLOCK recovery codes",
      "Each code can be used once. Store them offline and separately from your device.",
      "",
      ...codes,
      "",
    ].join("\n");
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "nexlock-recovery-codes.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <Card className="p-4 border-warning/40">
      <div className="flex items-start gap-2 text-[13px] font-semibold text-foreground mb-1">
        Save your recovery codes
      </div>
      <Alert variant="warning" className="mb-3">
        These 10 single-use codes are shown only once. Each code lets you sign in if you lose access to your
        authenticator. Using a code does not disable Google Authenticator.
      </Alert>
      <div className="relative rounded-lg border border-border bg-surface-muted p-3">
        <div
          className={`grid grid-cols-2 gap-x-6 gap-y-1.5 font-mono text-[13.5px] text-foreground transition ${
            revealed ? "" : "blur-[5px] select-none"
          }`}
          data-selectable
        >
          {codes.map((c) => (
            <span key={c}>{c}</span>
          ))}
        </div>
        {!revealed ? (
          <button
            type="button"
            onClick={() => setRevealed(true)}
            className="absolute inset-0 flex items-center justify-center gap-2 rounded-lg bg-surface/40 text-[13px] font-medium text-foreground hover:bg-surface/20"
          >
            <Eye className="h-4 w-4" /> Reveal codes
          </button>
        ) : null}
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(codes.join("\n"));
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            } catch {
              // ignore
            }
          }}
        >
          {copied ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? "Copied" : "Copy all"}
        </Button>
        <Button variant="secondary" size="sm" onClick={download}>
          <Download className="h-3.5 w-3.5" /> Download .txt
        </Button>
        {revealed ? (
          <Button variant="ghost" size="sm" onClick={() => setRevealed(false)}>
            <EyeOff className="h-3.5 w-3.5" /> Hide
          </Button>
        ) : null}
        <Button variant="primary" size="sm" className="ml-auto" onClick={onDone} disabled={!revealed}>
          {doneLabel}
        </Button>
      </div>
    </Card>
  );
}
