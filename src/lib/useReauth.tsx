import * as React from "react";
import type { ReauthInput } from "./types";
import { ReauthDialog } from "@/components/ui";

export interface ReauthRequest {
  title?: string;
  description?: string;
  confirmLabel?: string;
  methods?: string[];
  run: (reauth: ReauthInput) => Promise<void>;
}

export interface ReauthOptions {
  mfaEnabled: boolean;
  pinEnabled: boolean;
  helloEnabled: boolean;
  helloAvailable: boolean;
}

export function useReauth(opts: ReauthOptions) {
  const [request, setRequest] = React.useState<ReauthRequest | null>(null);

  const requested = request?.methods ?? ["password", "pin", "hello"];
  const allowed = requested.filter((m) => {
    if (m === "pin") return opts.pinEnabled;
    if (m === "hello") return opts.helloEnabled && opts.helloAvailable;
    return true;
  });

  const dialog = (
    <ReauthDialog
      open={request !== null}
      onOpenChange={(open) => {
        if (!open) setRequest(null);
      }}
      title={request?.title}
      description={request?.description}
      confirmLabel={request?.confirmLabel}
      methods={allowed.length > 0 ? allowed : ["password"]}
      helloAvailable={opts.helloEnabled && opts.helloAvailable}
      mfaEnabled={opts.mfaEnabled}
      onConfirm={async (reauth) => {
        if (!request) return;
        await request.run(reauth);
        setRequest(null);
      }}
    />
  );

  return { require: setRequest, dialog };
}
