import * as React from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { listen } from "@tauri-apps/api/event";
import { Toaster, toast } from "sonner";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import { applyTheme } from "@/lib/theme";
import type {
  AppSettings,
  BootstrapState,
  CloudSyncStatus,
  LoginResult,
  RecoveryFlowState,
} from "@/lib/types";
import { Sidebar, LogoMark, type PageKey } from "@/components/Sidebar";
import { Button, PageSpinner, Spinner, TooltipProvider } from "@/components/ui";
import { UnlockScreen } from "@/screens/Unlock";
import { Onboarding } from "@/screens/Onboarding";
import { RecoveryScreen } from "@/screens/Recovery";
import { LockPrompt } from "@/screens/LockPrompt";
import { UninstallAuth } from "@/screens/UninstallAuth";
import { QuitAuth } from "@/screens/QuitAuth";
import { Dashboard } from "@/screens/Dashboard";

const Applications = React.lazy(() =>
  import("@/screens/Applications").then((m) => ({ default: m.Applications })),
);
const Protection = React.lazy(() =>
  import("@/screens/Protection").then((m) => ({ default: m.Protection })),
);
const Authentication = React.lazy(() =>
  import("@/screens/Authentication").then((m) => ({ default: m.Authentication })),
);
const GoogleMfa = React.lazy(() =>
  import("@/screens/GoogleMfa").then((m) => ({ default: m.GoogleMfa })),
);
const ActivityLogs = React.lazy(() =>
  import("@/screens/ActivityLogs").then((m) => ({ default: m.ActivityLogs })),
);
const Notifications = React.lazy(() =>
  import("@/screens/Notifications").then((m) => ({ default: m.Notifications })),
);
const Settings = React.lazy(() =>
  import("@/screens/Settings").then((m) => ({ default: m.Settings })),
);

const VALID_PAGES: PageKey[] = [
  "dashboard",
  "applications",
  "protection",
  "authentication",
  "mfa",
  "logs",
  "notifications",
  "settings",
];

type View = "loading" | "onboarding" | "verify" | "unlock" | "recovery" | "main";

function isLockPromptWindow(): boolean {
  try {
    return getCurrentWindow().label === "lock-prompt";
  } catch {
    return false;
  }
}

function isUninstallAuthWindow(): boolean {
  try {
    return getCurrentWindow().label === "uninstall-auth";
  } catch {
    return false;
  }
}

function isQuitAuthWindow(): boolean {
  try {
    return getCurrentWindow().label === "quit-auth";
  } catch {
    return false;
  }
}

function isSessionEnded(message: string): boolean {
  return /unlock nexlock/i.test(message) || /session has ended/i.test(message);
}

function Splash() {
  return (
    <div className="flex h-full w-full flex-col items-center justify-center gap-3 bg-background">
      <LogoMark className="h-12 w-12" />
      <div className="text-[15px] font-semibold tracking-[0.12em] text-foreground">NEXLOCK</div>
      <Spinner />
    </div>
  );
}

function MainApp() {
  const [bootstrap, setBootstrap] = React.useState<BootstrapState | null>(null);
  const [bootError, setBootError] = React.useState<string | null>(null);
  const [view, setView] = React.useState<View>("loading");
  const [unlocked, setUnlocked] = React.useState(false);
  const [page, setPage] = React.useState<PageKey>("dashboard");
  const [settingsSection, setSettingsSection] = React.useState<string | null>(null);
  const [collapsed, setCollapsed] = React.useState(false);
  const [unread, setUnread] = React.useState(0);
  const [agentRunning, setAgentRunning] = React.useState(false);
  const [agentPaused, setAgentPaused] = React.useState(false);
  const [cloud, setCloud] = React.useState<CloudSyncStatus | null>(null);
  const [recoveryFlow, setRecoveryFlow] = React.useState<RecoveryFlowState | null>(null);
  const [dark, setDark] = React.useState(false);
  const [onboardingStep, setOnboardingStep] = React.useState<"register" | "verify">("register");

  const unlockedRef = React.useRef(false);
  unlockedRef.current = unlocked;
  const viewRef = React.useRef<View>(view);
  viewRef.current = view;

  const refreshBootstrap = React.useCallback(async () => {
    try {
      const b = await api.bootstrap();
      setBootstrap(b);
      setBootError(null);
    } catch (e) {
      setBootError(errorMessage(e));
    }
  }, []);

  // Initial bootstrap.
  React.useEffect(() => {
    let cancelled = false;
    api
      .bootstrap()
      .then((b) => {
        if (cancelled) return;
        setBootstrap(b);
        setBootError(null);
        setOnboardingStep(b.hasAccount ? "verify" : "register");
        setView(b.hasAccount ? "unlock" : "onboarding");
      })
      .catch((e) => {
        if (!cancelled) setBootError(errorMessage(e));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Apply appearance settings whenever they change, and follow Windows theme changes.
  React.useEffect(() => {
    const ps = bootstrap?.publicSettings;
    if (!ps) return;
    setDark(applyTheme(ps));
    let mq: MediaQueryList | null = null;
    const onScheme = () => {
      if (ps.theme === "system") setDark(applyTheme({ ...ps, theme: "system" }));
    };
    try {
      mq = window.matchMedia("(prefers-color-scheme: dark)");
      mq.addEventListener("change", onScheme);
    } catch {
      // ignore
    }
    return () => {
      try {
        mq?.removeEventListener("change", onScheme);
      } catch {
        // ignore
      }
    };
  }, [bootstrap?.publicSettings]);

  // Keep the sidebar state in sync with persisted preferences.
  React.useEffect(() => {
    if (bootstrap) setCollapsed(bootstrap.publicSettings.sidebarCollapsed);
  }, [bootstrap?.publicSettings.sidebarCollapsed]); // eslint-disable-line react-hooks/exhaustive-deps

  const lockToUnlock = React.useCallback(
    async (reason?: string) => {
      setUnlocked(false);
      unlockedRef.current = false;
      setView("unlock");
      setOnboardingStep("verify");
      await refreshBootstrap();
      if (reason) toast.message(reason);
    },
    [refreshBootstrap],
  );

  const handleUnlocked = React.useCallback(
    async (result: LoginResult) => {
      setUnlocked(true);
      unlockedRef.current = true;
      await refreshBootstrap();
      setView("main");
      let initial: PageKey = "dashboard";
      try {
        const s = await api.getSettings();
        if (VALID_PAGES.includes(s.defaultPage as PageKey)) initial = s.defaultPage as PageKey;
      } catch {
        // fall back to dashboard
      }
      setPage(initial);
      if (!result.emailConfigured) {
        toast.message("SMTP email delivery is not configured yet. Set it up in Settings > Email & SMTP for verification, recovery, and intruder photo alerts.");
      } else if (!result.emailVerified) {
        toast.message("Your email address is not verified yet. Verify it to enable account recovery.");
      } else {
        toast.success(`Unlocked. Welcome back, ${result.email}.`);
      }
      // Pull initial counts and agent status.
      api.unreadNotifications().then(setUnread).catch(() => undefined);
      api.cloudStatus().then(setCloud).catch(() => undefined);
      api
        .dashboard()
        .then((d) => {
          setAgentRunning(d.agentRunning);
          setAgentPaused(d.agentPaused);
        })
        .catch(() => undefined);
    },
    [refreshBootstrap],
  );

  const handleLogout = React.useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Session may already have expired; still return to the unlock screen.
    }
    setUnlocked(false);
    unlockedRef.current = false;
    setUnread(0);
    await refreshBootstrap();
    setOnboardingStep("verify");
    setView("unlock");
    toast.success("Locked. Your protection agent keeps running in the background.");
  }, [refreshBootstrap]);

  // Deep links (nexlock://verify-email/<token>, nexlock://recovery/<token>, nexlock://email-change/<token>).
  React.useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen<{ kind: string; token: string }>("deep-link", async (event) => {
      const { kind, token } = event.payload;
      if (kind === "verify-email") {
        try {
          const res = await api.verifyEmailLink(token);
          await refreshBootstrap();
          toast.success(`Email address ${res.email} verified.`);
          if (!unlockedRef.current) {
            setOnboardingStep("verify");
            setView("verify");
          }
        } catch (e) {
          toast.error(errorMessage(e));
        }
      } else if (kind === "email-change") {
        if (!unlockedRef.current) {
          toast.message("Unlock NEXLOCK, then verify your new email from Authentication settings.");
          return;
        }
        try {
          const res = await api.verifyEmailChangeLink(token);
          await refreshBootstrap();
          toast.success(`Email address changed to ${res.email}.`);
        } catch (e) {
          toast.error(errorMessage(e));
        }
      } else if (kind === "recovery") {
        try {
          const state = await api.recoveryVerifyEmailLink(token);
          setRecoveryFlow(state);
          setView("recovery");
        } catch (e) {
          toast.error(errorMessage(e));
        }
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      unlisten?.();
    };
  }, [refreshBootstrap]);

  // Cloud sync events and lightweight polling while unlocked.
  React.useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen("cloud-sync", () => {
      if (!unlockedRef.current) return;
      api.cloudStatus().then(setCloud).catch(() => undefined);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      unlisten?.();
    };
  }, []);

  React.useEffect(() => {
    if (!unlocked || view !== "main") return;
    let cancelled = false;
    const tick = async () => {
      try {
        const n = await api.unreadNotifications();
        if (!cancelled) setUnread(n);
        const cs = await api.cloudStatus();
        if (!cancelled) setCloud(cs);
        const d = await api.dashboard();
        if (!cancelled) {
          setAgentRunning(d.agentRunning);
          setAgentPaused(d.agentPaused);
        }
      } catch (e) {
        if (!cancelled && isSessionEnded(errorMessage(e))) {
          void lockToUnlock("Your session ended. Unlock NEXLOCK again to continue.");
        }
      }
    };
    const t = setInterval(tick, 15000);
    return () => {
      cancelled = true;
      clearInterval(t);
    };
  }, [unlocked, view, lockToUnlock]);

  const navigate = React.useCallback((target: PageKey, section?: string) => {
    setPage(target);
    setSettingsSection(section ?? null);
  }, []);

  const toggleCollapse = React.useCallback(() => {
    setCollapsed((prev) => {
      const next = !prev;
      api.setSidebarCollapsed(next).catch(() => undefined);
      setBootstrap((b) =>
        b ? { ...b, publicSettings: { ...b.publicSettings, sidebarCollapsed: next } } : b,
      );
      return next;
    });
  }, []);

  const onSettingsApplied = React.useCallback((s: AppSettings) => {
    setBootstrap((prev) =>
      prev
        ? {
            ...prev,
            publicSettings: {
              theme: s.theme,
              accent: s.accent,
              sidebarCollapsed: s.sidebarCollapsed,
              reduceAnimations: s.reduceAnimations,
              language: s.language,
            },
          }
        : prev,
    );
    applyTheme({
      theme: s.theme,
      accent: s.accent,
      reduceAnimations: s.reduceAnimations,
    });
  }, []);

  let content: React.ReactNode = null;

  if (!bootstrap) {
    content = bootError ? (
      <div className="flex h-full w-full flex-col items-center justify-center gap-4 bg-background p-6 text-center">
        <AlertTriangle className="h-8 w-8 text-danger" />
        <div>
          <div className="text-[15px] font-semibold text-foreground">NEXLOCK could not start</div>
          <div className="mt-1 max-w-md text-[13px] text-muted-foreground break-words">{bootError}</div>
        </div>
        <Button variant="secondary" onClick={() => void refreshBootstrap()}>
          <RefreshCw className="h-4 w-4" /> Try again
        </Button>
      </div>
    ) : (
      <Splash />
    );
  } else if (view === "loading") {
    content = <Splash />;
  } else if (view === "onboarding" || view === "verify") {
    content = (
      <Onboarding
        key={view}
        bootstrap={bootstrap}
        initialStep={onboardingStep}
        onRefresh={async () => {
          await refreshBootstrap();
        }}
        onGoUnlock={async () => {
          await refreshBootstrap();
          setOnboardingStep("verify");
          setView("unlock");
        }}
      />
    );
  } else if (view === "recovery") {
    content = (
      <RecoveryScreen
        key={recoveryFlow?.flowToken ?? "new"}
        initialFlow={recoveryFlow}
        onDone={async () => {
          setRecoveryFlow(null);
          await refreshBootstrap();
          setOnboardingStep("verify");
          setView("unlock");
        }}
      />
    );
  } else if (view === "unlock" || !bootstrap.hasAccount) {
    content = (
      <UnlockScreen
        bootstrap={bootstrap}
        onUnlocked={handleUnlocked}
        onVerifyEmail={() => {
          setOnboardingStep("verify");
          setView("verify");
        }}
        onRecovery={() => {
          setRecoveryFlow(null);
          setView("recovery");
        }}
      />
    );
  } else {
    content = (
      <div className="flex h-full w-full bg-background">
        <Sidebar
          page={page}
          onNavigate={navigate}
          collapsed={collapsed}
          onToggleCollapse={toggleCollapse}
          unread={unread}
          protectionPaused={agentPaused}
          agentRunning={agentRunning || bootstrap.agentRunning}
          cloud={cloud ? { enabled: cloud.enabled, signedIn: cloud.signedIn, online: cloud.online } : null}
          smtpConfigured={bootstrap.smtpConfigured}
          mfaEnabled={bootstrap.mfaEnabled}
        />
        <main className="relative min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[1100px] px-6 py-6">
            <React.Suspense fallback={<PageSpinner />}>
              {page === "dashboard" ? (
                <Dashboard bootstrap={bootstrap} navigate={navigate} />
              ) : page === "applications" ? (
                <Applications bootstrap={bootstrap} refreshBootstrap={refreshBootstrap} />
              ) : page === "protection" ? (
                <Protection bootstrap={bootstrap} refreshBootstrap={refreshBootstrap} />
              ) : page === "authentication" ? (
                <Authentication bootstrap={bootstrap} refreshBootstrap={refreshBootstrap} navigate={navigate} />
              ) : page === "mfa" ? (
                <GoogleMfa bootstrap={bootstrap} refreshBootstrap={refreshBootstrap} />
              ) : page === "logs" ? (
                <ActivityLogs />
              ) : page === "notifications" ? (
                <Notifications onUnreadChange={setUnread} />
              ) : page === "settings" ? (
                <Settings
                  bootstrap={bootstrap}
                  refreshBootstrap={refreshBootstrap}
                  onSettingsApplied={onSettingsApplied}
                  onOpenPage={navigate}
                  initialSection={settingsSection}
                />
              ) : null}
            </React.Suspense>
          </div>
        </main>
      </div>
    );
  }

  // Expose a way for shell pages to lock the UI explicitly through a custom event.
  React.useEffect(() => {
    const onLock = () => {
      void handleLogout();
    };
    window.addEventListener("nexlock:lock", onLock);
    return () => window.removeEventListener("nexlock:lock", onLock);
  }, [handleLogout]);

  return (
    <TooltipProvider>
      <div className="h-full w-full overflow-hidden bg-background text-foreground">{content}</div>
      <Toaster
        position="bottom-right"
        theme={dark ? "dark" : "light"}
        closeButton
        toastOptions={{
          style: {
            background: "var(--surface)",
            color: "var(--foreground)",
            border: "1px solid var(--border)",
            borderRadius: "10px",
          },
        }}
      />
    </TooltipProvider>
  );
}

export default function App() {
  if (isLockPromptWindow()) return <LockPrompt />;
  if (isUninstallAuthWindow()) return <UninstallAuth />;
  if (isQuitAuthWindow()) return <QuitAuth />;
  return <MainApp />;
}
