import * as React from "react";
import {
  Bell,
  Camera,
  Check,
  Cloud,
  ExternalLink,
  Eye,
  Globe,
  Heart,
  Info,
  KeyRound,
  Laptop,
  Mail,
  Palette,
  RefreshCw,
  Save,
  Send,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import { SMTP_PRESETS, type SmtpPreset } from "@/lib/smtpPresets";
import type {
  AppSettings,
  BootstrapState,
  IntruderCapture,
  SmtpSettingsInput,
  SmtpSettingsPublic,
  SystemInfo,
} from "@/lib/types";
import { useReauth } from "@/lib/useReauth";
import { cn, formatDateTime } from "@/lib/utils";
import type { PageKey } from "@/components/Sidebar";
import { CloudSyncCard } from "@/components/CloudSyncCard";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  Dialog,
  Field,
  Input,
  PageHeader,
  PageSpinner,
  PasswordInput,
  Select,
  SettingRow,
  Spinner,
  Switch,
} from "@/components/ui";

const ACCENTS: { key: string; label: string; swatch: string }[] = [
  { key: "blue", label: "Blue", swatch: "#2563EB" },
  { key: "indigo", label: "Indigo", swatch: "#4F46E5" },
  { key: "teal", label: "Teal", swatch: "#0D9488" },
  { key: "violet", label: "Violet", swatch: "#7C3AED" },
  { key: "slate", label: "Slate", swatch: "#475569" },
];

const PAGES: { key: PageKey; label: string }[] = [
  { key: "dashboard", label: "Dashboard" },
  { key: "applications", label: "Applications" },
  { key: "protection", label: "Protection" },
  { key: "authentication", label: "Authentication" },
  { key: "mfa", label: "Google MFA" },
  { key: "logs", label: "Activity Logs" },
  { key: "notifications", label: "Notifications" },
  { key: "settings", label: "Settings" },
];

const SECURITY_KEYS: (keyof AppSettings)[] = [
  "sessionTimeoutMinutes",
  "failedAttemptLimit",
  "lockoutDurationMinutes",
  "emailCodeExpiryMinutes",
  "resetCodeExpiryMinutes",
  "resendCooldownSeconds",
  "requireMfaForUnlock",
  "requireReauthSensitive",
  "requireEmailForUninstall",
  "tamperGuardEnabled",
  "intruderCaptureEnabled",
  "intruderCaptureThreshold",
  "intruderRetentionLimit",
];

const SECTIONS = [
  { id: "sec-general", label: "General", icon: SlidersHorizontal },
  { id: "sec-appearance", label: "Appearance", icon: Palette },
  { id: "sec-security", label: "Security", icon: ShieldAlert },
  { id: "sec-email", label: "Email & SMTP", icon: Mail },
  { id: "sec-cloud", label: "Cloud sync", icon: Cloud },
  { id: "sec-about", label: "About", icon: Info },
];

export function Settings({
  bootstrap,
  refreshBootstrap,
  onSettingsApplied,
  onOpenPage,
  initialSection,
}: {
  bootstrap: BootstrapState;
  refreshBootstrap: () => Promise<void>;
  onSettingsApplied: (settings: AppSettings) => void;
  onOpenPage: (page: PageKey) => void;
  initialSection?: string | null;
}) {
  const reauth = useReauth({
    mfaEnabled: bootstrap.mfaEnabled,
    pinEnabled: bootstrap.pinEnabled,
    helloEnabled: bootstrap.helloEnabled,
    helloAvailable: bootstrap.helloAvailable,
  });

  const [settings, setSettings] = React.useState<AppSettings | null>(null);
  const [savedSettings, setSavedSettings] = React.useState<AppSettings | null>(null);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [activeSection, setActiveSection] = React.useState("sec-general");

  const load = React.useCallback(async () => {
    try {
      const s = await api.getSettings();
      setSettings(s);
      setSavedSettings(s);
      setLoadError(null);
    } catch (e) {
      setLoadError(errorMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!initialSection || !settings) return;
    setActiveSection(initialSection);
    const t = setTimeout(() => {
      document.getElementById(initialSection)?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 60);
    return () => clearTimeout(t);
  }, [initialSection, settings !== null]); // eslint-disable-line react-hooks/exhaustive-deps

  const dirty = React.useMemo(() => {
    if (!settings || !savedSettings) return false;
    return JSON.stringify(settings) !== JSON.stringify(savedSettings);
  }, [settings, savedSettings]);

  const securityDirty = React.useMemo(() => {
    if (!settings || !savedSettings) return false;
    return SECURITY_KEYS.some(
      (k) => JSON.stringify(settings[k]) !== JSON.stringify(savedSettings[k]),
    );
  }, [settings, savedSettings]);

  const generalDirty = React.useMemo(() => {
    if (!settings || !savedSettings) return false;
    return (["defaultPage", "language", "startWithWindows", "minimizeToTray"] as (keyof AppSettings)[]).some(
      (k) => settings[k] !== savedSettings[k],
    );
  }, [settings, savedSettings]);

  const patched = <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => {
    setSettings((prev) => (prev ? { ...prev, [key]: value } : prev));
  };

  const applySaved = async (saved: AppSettings) => {
    setSettings(saved);
    setSavedSettings(saved);
    onSettingsApplied(saved);
    await refreshBootstrap();
  };

  const saveAll = () => {
    if (!settings) return;
    const next = settings;
    const needsReauth = securityDirty;
    if (needsReauth) {
      reauth.require({
        title: "Save security settings?",
        description:
          "Changing security settings requires your primary credential" +
          (bootstrap.mfaEnabled ? " and a current Google Authenticator code." : "."),
        confirmLabel: "Save settings",
        run: async (r) => {
          try {
            const saved = await api.updateSettings(next, r);
            await applySaved(saved);
            toast.success("Security settings saved.");
          } catch (e) {
            toast.error(errorMessage(e));
            throw e;
          }
        },
      });
      return;
    }
    void doSave(next);
  };

  const doSave = async (next: AppSettings) => {
    setSaving(true);
    try {
      const saved = await api.updateSettings(next, null);
      await applySaved(saved);
      toast.success("Settings saved.");
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  // Quick apply for appearance-only changes (no reauth needed).
  // Preserve any unsaved draft edits in General/Security while persisting only appearance.
  const applyAppearance = async (patch: Partial<AppSettings>) => {
    if (!settings || !savedSettings) return;
    const prevSaved = savedSettings;
    const next: AppSettings = { ...prevSaved, ...patch };
    setSettings((prev) => (prev ? { ...prev, ...patch } : prev));
    try {
      const saved = await api.updateSettings(next, null);
      setSavedSettings(saved);
      setSettings((prev) => (prev ? { ...prev, ...patch } : saved));
      onSettingsApplied(saved);
      await refreshBootstrap();
    } catch (e) {
      toast.error(errorMessage(e));
      setSettings((prev) => {
        if (!prev) return prevSaved;
        const reverted: AppSettings = { ...prev };
        for (const key of Object.keys(patch) as (keyof AppSettings)[]) {
          Object.assign(reverted, { [key]: prevSaved[key] });
        }
        return reverted;
      });
    }
  };

  const resetDraft = () => {
    if (savedSettings) setSettings(savedSettings);
  };

  const scrollTo = (id: string) => {
    setActiveSection(id);
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  if (!settings) {
    return (
      <div>
        <PageHeader title="Settings" description="Preferences, security, email, cloud sync, and about" />
        {loadError ? <Alert>{loadError}</Alert> : <PageSpinner />}
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Preferences, security options, email delivery, cloud sync, and about"
        actions={
          dirty ? (
            <>
              <Button variant="ghost" onClick={resetDraft} disabled={saving}>
                Discard
              </Button>
              <Button variant="primary" loading={saving} onClick={saveAll}>
                <Save className="h-4 w-4" /> Save changes
              </Button>
            </>
          ) : undefined
        }
      />

      {loadError ? <Alert className="mb-4">{loadError}</Alert> : null}

      <div className="flex flex-col gap-5 lg:flex-row lg:items-start">
        {/* Section nav */}
        <nav className="lg:sticky lg:top-0 lg:w-[168px] shrink-0">
          <div className="flex flex-wrap gap-1 lg:flex-col">
            {SECTIONS.map((s) => {
              const Icon = s.icon;
              const active = activeSection === s.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => scrollTo(s.id)}
                  className={cn(
                    "flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-[12.5px] font-medium transition-colors",
                    active
                      ? "bg-accent-soft text-accent"
                      : "text-muted-foreground hover:bg-surface-muted hover:text-foreground",
                  )}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" /> {s.label}
                </button>
              );
            })}
          </div>
        </nav>

        <div className="min-w-0 flex-1 space-y-4">
          {/* General */}
          <Card id="sec-general" className="scroll-mt-2">
            <CardHeader
              icon={<SlidersHorizontal className="h-[18px] w-[18px]" />}
              title="General"
              description="Startup, tray, and default page behavior"
              action={generalDirty ? <Badge variant="accent">Unsaved changes</Badge> : undefined}
            />
            <CardContent>
              <SettingRow
                title="Start with Windows"
                description="Launch NEXLOCK automatically when you sign in to Windows (adds an entry under HKCU Run)."
              >
                <Switch
                  checked={settings.startWithWindows}
                  onCheckedChange={(v) => patched("startWithWindows", v)}
                  aria-label="Start with Windows"
                />
              </SettingRow>
              <SettingRow
                title="Minimize to tray when closing the window"
                description="Keep the agent and tray icon running when you close the window. Use the tray menu to quit completely."
              >
                <Switch
                  checked={settings.minimizeToTray}
                  onCheckedChange={(v) => patched("minimizeToTray", v)}
                  aria-label="Minimize to tray"
                />
              </SettingRow>
              <SettingRow title="Default page" description="Page shown after unlocking NEXLOCK.">
                <Select
                  value={settings.defaultPage}
                  onChange={(e) => patched("defaultPage", e.target.value)}
                  className="w-[170px]"
                  aria-label="Default page"
                >
                  {PAGES.map((p) => (
                    <option key={p.key} value={p.key}>
                      {p.label}
                    </option>
                  ))}
                </Select>
              </SettingRow>
              <SettingRow title="Language" description="Interface language. More languages are planned.">
                <Select
                  value={settings.language}
                  onChange={(e) => patched("language", e.target.value)}
                  className="w-[140px]"
                  aria-label="Language"
                >
                  <option value="en">English</option>
                </Select>
              </SettingRow>
              {generalDirty ? (
                <div className="mt-4 flex items-center justify-end gap-2">
                  <Button variant="ghost" size="sm" onClick={() => savedSettings && setSettings(savedSettings)}>
                    Discard
                  </Button>
                  <Button variant="primary" size="sm" loading={saving} onClick={saveAll}>
                    <Save className="h-3.5 w-3.5" /> Save general
                  </Button>
                </div>
              ) : null}
            </CardContent>
          </Card>

          {/* Appearance */}
          <Card id="sec-appearance" className="scroll-mt-2">
            <CardHeader
              icon={<Palette className="h-[18px] w-[18px]" />}
              title="Appearance"
              description="Theme, accent color, and animations. Applied immediately."
            />
            <CardContent>
              <SettingRow title="Theme" description="Choose light, dark, or follow the Windows setting.">
                <div className="flex rounded-lg border border-border bg-surface-muted p-0.5" role="radiogroup" aria-label="Theme">
                  {(["light", "dark", "system"] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      role="radio"
                      aria-checked={settings.theme === t}
                      onClick={() => void applyAppearance({ theme: t })}
                      className={cn(
                        "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[12.5px] font-medium capitalize transition-colors",
                        settings.theme === t
                          ? "bg-surface text-foreground border border-border"
                          : "text-muted-foreground hover:text-foreground border border-transparent",
                      )}
                    >
                      {t === "light" ? <Sparkles className="h-3.5 w-3.5" /> : t === "dark" ? <Eye className="h-3.5 w-3.5" /> : <Laptop className="h-3.5 w-3.5" />}
                      {t}
                    </button>
                  ))}
                </div>
              </SettingRow>
              <SettingRow title="Accent color" description="Used for primary buttons, active navigation, and focus rings.">
                <div className="flex items-center gap-1.5" role="radiogroup" aria-label="Accent color">
                  {ACCENTS.map((a) => (
                    <button
                      key={a.key}
                      type="button"
                      role="radio"
                      aria-checked={settings.accent === a.key}
                      aria-label={a.label}
                      title={a.label}
                      onClick={() => void applyAppearance({ accent: a.key })}
                      className={cn(
                        "flex h-7 w-7 items-center justify-center rounded-full border-2 transition-transform hover:scale-105",
                        settings.accent === a.key ? "border-foreground" : "border-transparent",
                      )}
                    >
                      <span className="h-4 w-4 rounded-full" style={{ backgroundColor: a.swatch }} />
                    </button>
                  ))}
                </div>
              </SettingRow>
              <SettingRow title="Collapse sidebar by default" description="Show the compact icon-only navigation bar.">
                <Switch
                  checked={settings.sidebarCollapsed}
                  onCheckedChange={(v) => void applyAppearance({ sidebarCollapsed: v })}
                  aria-label="Collapse sidebar by default"
                />
              </SettingRow>
              <SettingRow title="Reduce animations" description="Minimize transitions and motion across the interface.">
                <Switch
                  checked={settings.reduceAnimations}
                  onCheckedChange={(v) => void applyAppearance({ reduceAnimations: v })}
                  aria-label="Reduce animations"
                />
              </SettingRow>
            </CardContent>
          </Card>

          {/* Security */}
          <Card id="sec-security" className="scroll-mt-2">
            <CardHeader
              icon={<ShieldAlert className="h-[18px] w-[18px]" />}
              title="Security"
              description="Lockout, session, recovery, and unlock protection settings"
              action={securityDirty ? <Badge variant="accent">Unsaved changes</Badge> : undefined}
            />
            <CardContent>
              <SettingRow
                title="Session timeout"
                description="Minutes of inactivity before the dashboard locks itself and requires unlocking again. (5-480)"
              >
                <Input
                  type="number"
                  min={5}
                  max={480}
                  className="w-[92px]"
                  value={settings.sessionTimeoutMinutes}
                  onChange={(e) => patched("sessionTimeoutMinutes", Number(e.target.value) || 5)}
                  aria-label="Session timeout in minutes"
                />
              </SettingRow>
              <SettingRow
                title="Failed attempt limit"
                description="Wrong password, PIN, or Hello attempts before a temporary lockout. (3-20)"
              >
                <Input
                  type="number"
                  min={3}
                  max={20}
                  className="w-[92px]"
                  value={settings.failedAttemptLimit}
                  onChange={(e) => patched("failedAttemptLimit", Number(e.target.value) || 3)}
                  aria-label="Failed attempt limit"
                />
              </SettingRow>
              <SettingRow
                title="Lockout duration"
                description="Minutes to wait after too many failed attempts. (1-1440)"
              >
                <Input
                  type="number"
                  min={1}
                  max={1440}
                  className="w-[92px]"
                  value={settings.lockoutDurationMinutes}
                  onChange={(e) => patched("lockoutDurationMinutes", Number(e.target.value) || 1)}
                  aria-label="Lockout duration in minutes"
                />
              </SettingRow>
              <SettingRow
                title="Email verification code expiry"
                description="Minutes before a verification or email-change code expires. (5-60)"
              >
                <Input
                  type="number"
                  min={5}
                  max={60}
                  className="w-[92px]"
                  value={settings.emailCodeExpiryMinutes}
                  onChange={(e) => patched("emailCodeExpiryMinutes", Number(e.target.value) || 10)}
                  aria-label="Email code expiry in minutes"
                />
              </SettingRow>
              <SettingRow
                title="Password recovery code expiry"
                description="Minutes before a password recovery code expires. (5-60)"
              >
                <Input
                  type="number"
                  min={5}
                  max={60}
                  className="w-[92px]"
                  value={settings.resetCodeExpiryMinutes}
                  onChange={(e) => patched("resetCodeExpiryMinutes", Number(e.target.value) || 15)}
                  aria-label="Recovery code expiry in minutes"
                />
              </SettingRow>
              <SettingRow
                title="Resend cooldown"
                description="Seconds to wait before requesting another email code. (30-300)"
              >
                <Input
                  type="number"
                  min={30}
                  max={300}
                  className="w-[92px]"
                  value={settings.resendCooldownSeconds}
                  onChange={(e) => patched("resendCooldownSeconds", Number(e.target.value) || 60)}
                  aria-label="Resend cooldown in seconds"
                />
              </SettingRow>
              <SettingRow
                title="Require Google Authenticator for app unlock"
                description={
                  bootstrap.mfaEnabled
                    ? "When enabled, opening a protected application requires your primary credential AND a current 6-digit TOTP code."
                    : "Enable Google Authenticator first in the Google MFA page."
                }
              >
                <Switch
                  checked={settings.requireMfaForUnlock}
                  disabled={!bootstrap.mfaEnabled && !settings.requireMfaForUnlock}
                  onCheckedChange={(v) => patched("requireMfaForUnlock", v)}
                  aria-label="Require MFA for app unlock"
                />
              </SettingRow>
              <SettingRow
                title="Require re-authentication for sensitive changes"
                description="Ask for your master password or PIN again before changing protection rules, disabling apps, or changing security settings."
              >
                <Switch
                  checked={settings.requireReauthSensitive}
                  onCheckedChange={(v) => patched("requireReauthSensitive", v)}
                  aria-label="Require re-authentication for sensitive changes"
                />
              </SettingRow>
              <SettingRow
                title="Protect Task Manager (Tamper Guard)"
                description="Locks Windows Task Manager behind your NEXLOCK credentials whenever protected apps are active. Install the elevated agent task in Protection to also block elevated Task Manager windows."
              >
                <Switch
                  checked={settings.tamperGuardEnabled}
                  onCheckedChange={(v) => patched("tamperGuardEnabled", v)}
                  aria-label="Protect Task Manager"
                />
              </SettingRow>
              <SettingRow
                title="Require email verification to uninstall"
                description={
                  bootstrap.smtpConfigured
                    ? "Uninstalling already asks for your primary credential and Google Authenticator (if enabled). Turn this on to also require a 6-digit email code (needs internet)."
                    : "Configure SMTP in Email & SMTP first. Uninstalling still requires your primary credential and Google Authenticator offline."
                }
              >
                <Switch
                  checked={settings.requireEmailForUninstall}
                  disabled={!bootstrap.smtpConfigured && !settings.requireEmailForUninstall}
                  onCheckedChange={(v) => patched("requireEmailForUninstall", v)}
                  aria-label="Require email verification to uninstall"
                />
              </SettingRow>

              <IntruderCapturePanel settings={settings} smtpConfigured={bootstrap.smtpConfigured} onPatch={patched} />

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3.5 py-3">
                <div className="flex items-center gap-2.5">
                  <KeyRound className="h-4 w-4 text-muted-foreground" />
                  <div>
                    <div className="text-[13px] font-medium text-foreground">Google MFA and recovery codes</div>
                    <div className="text-[12px] text-muted-foreground">
                      {bootstrap.mfaEnabled
                        ? "Google Authenticator is enabled. Manage authenticator, recovery codes, and history."
                        : "Add a second factor with Google Authenticator to protect sensitive actions."}
                    </div>
                  </div>
                </div>
                <Button variant="secondary" size="sm" onClick={() => onOpenPage("mfa")}>
                  Open Google MFA
                </Button>
              </div>

              {securityDirty ? (
                <div className="mt-4 flex items-center justify-end gap-2">
                  <Button variant="ghost" size="sm" onClick={() => savedSettings && setSettings(savedSettings)}>
                    Discard
                  </Button>
                  <Button variant="primary" size="sm" loading={saving} onClick={saveAll}>
                    <Save className="h-3.5 w-3.5" /> Save security settings
                  </Button>
                </div>
              ) : null}
            </CardContent>
          </Card>

          {/* Email & SMTP */}
          <EmailSmtpCard smtpConfigured={bootstrap.smtpConfigured} onSaved={refreshBootstrap} />

          {/* Cloud sync */}
          <div id="sec-cloud" className="scroll-mt-2">
            <CloudSyncCard onStatusChange={() => void refreshBootstrap()} />
          </div>

          {/* Notifications link */}
          <Card>
            <CardHeader
              icon={<Bell className="h-[18px] w-[18px]" />}
              title="Notifications"
              description="Choose which events notify you in-app or by email"
            />
            <CardContent className="flex items-center justify-between gap-3">
              <p className="text-[12.5px] text-muted-foreground">
                Alert preferences and the email delivery log live on the Notifications page.
              </p>
              <Button variant="secondary" size="sm" onClick={() => onOpenPage("notifications")}>
                Open Notifications
              </Button>
            </CardContent>
          </Card>

          {/* About */}
          <AboutCard />

          <div className="flex items-center justify-between pt-1 pb-2 text-[12px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5" /> NEXLOCK {bootstrap.appVersion} - local-first security
            </span>
            {dirty ? (
              <span className="inline-flex items-center gap-1 text-accent">
                <span className="h-1.5 w-1.5 rounded-full bg-accent" /> Unsaved changes
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-success">
                <Check className="h-3.5 w-3.5" /> All changes saved
              </span>
            )}
          </div>
        </div>
      </div>

      {reauth.dialog}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Email & SMTP card
// ---------------------------------------------------------------------------

function EmailSmtpCard({
  smtpConfigured,
  onSaved,
}: {
  smtpConfigured: boolean;
  onSaved: () => Promise<void>;
}) {
  const [info, setInfo] = React.useState<SmtpSettingsPublic | null>(null);
  const [form, setForm] = React.useState<SmtpSettingsInput>({
    host: "",
    port: 465,
    tlsMode: "tls",
    username: "",
    password: "",
    senderEmail: "",
    senderName: "NEXLOCK",
  });
  const [passwordTouched, setPasswordTouched] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [advanced, setAdvanced] = React.useState(false);
  const [presetTip, setPresetTip] = React.useState<string | null>(null);

  const applyInfo = (p: SmtpSettingsPublic) => {
    setInfo(p);
    setForm({
      host: p.host,
      port: p.port || 465,
      tlsMode: p.tlsMode || "tls",
      username: p.username,
      password: "",
      senderEmail: p.senderEmail,
      senderName: p.senderName || "NEXLOCK",
    });
    setPasswordTouched(false);
  };

  React.useEffect(() => {
    api
      .getSmtpSettings()
      .then(applyInfo)
      .catch((e) => setError(errorMessage(e)));
  }, []);

  const applyPreset = (p: SmtpPreset) => {
    setForm((f) => ({
      ...f,
      host: p.host,
      port: p.port,
      tlsMode: p.tlsMode,
      username: f.username || f.senderEmail,
      senderEmail: f.senderEmail || f.username,
    }));
    setPresetTip(p.tip);
    setAdvanced(true);
  };

  const save = async () => {
    setError(null);
    setNotice(null);
    if (!form.host.trim() || !form.senderEmail.trim()) {
      setError("SMTP host and sender email are required.");
      return;
    }
    setBusy(true);
    try {
      const saved = await api.saveSmtpSettings({
        ...form,
        host: form.host.trim(),
        username: form.username.trim(),
        senderEmail: form.senderEmail.trim(),
        senderName: form.senderName.trim() || "NEXLOCK",
        password: passwordTouched && form.password ? form.password : null,
      });
      applyInfo(saved);
      setNotice(
        saved.configured
          ? "SMTP settings saved. The password is encrypted and never shown again."
          : "Saved, but email delivery is still incomplete. Check the fields above.",
      );
      toast.success("SMTP settings saved.");
      await onSaved();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setError(null);
    setNotice(null);
    setTesting(true);
    try {
      const out = await api.testSmtp();
      const sent = out.sent ?? out.ok ?? false;
      if (sent) {
        toast.success("Test email sent to your registered address.");
        setNotice("Test email sent. Check your inbox (and spam folder).");
      } else {
        setError(`Test email failed${out.error ? `: ${out.error}` : "."}`);
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setTesting(false);
    }
  };

  if (!info) {
    return (
      <Card id="sec-email" className="scroll-mt-2">
        <CardHeader
          icon={<Mail className="h-[18px] w-[18px]" />}
          title="Email & SMTP"
          description="Outgoing mail server for verification, recovery, and alert emails"
        />
        <CardContent>
          {error ? <Alert>{error}</Alert> : <div className="text-[13px] text-muted-foreground">Loading SMTP settings...</div>}
        </CardContent>
      </Card>
    );
  }

  const configured = info.configured || smtpConfigured;

  return (
    <Card id="sec-email" className="scroll-mt-2">
      <CardHeader
        icon={<Mail className="h-[18px] w-[18px]" />}
        title="Email & SMTP"
        description="Outgoing mail server for verification codes, password recovery, and security alerts"
        action={
          configured ? (
            <Badge variant="success">
              <Check className="h-3 w-3" /> Configured
            </Badge>
          ) : (
            <Badge variant="warning">Not configured</Badge>
          )
        }
      />
      <CardContent className="space-y-4">
        <Alert variant="info">
          Email is optional. Verification codes, password recovery, and alert emails need a working SMTP server.
          Everything else in NEXLOCK works offline without email. The SMTP password is stored encrypted with a key
          protected by Windows DPAPI and is never returned to this screen.
          {info.source === "environment" ? " Current settings come from NEXLOCK_SMTP_* environment variables." : ""}
        </Alert>

        {error ? <Alert>{error}</Alert> : null}
        {notice ? <Alert variant="success">{notice}</Alert> : null}

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {SMTP_PRESETS.map((p) => (
              <Button key={p.id} variant="secondary" size="sm" onClick={() => applyPreset(p)}>
                {p.label}
              </Button>
            ))}
            <Button variant="ghost" size="sm" onClick={() => setAdvanced((v) => !v)}>
              {advanced ? "Hide server details" : "Edit server details"}
            </Button>
          </div>
          {presetTip ? <div className="text-[11.5px] text-muted-foreground">{presetTip}</div> : null}
        </div>

        {advanced || !configured ? (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="SMTP host">
              <Input
                value={form.host}
                placeholder="smtp.gmail.com"
                onChange={(e) => setForm((f) => ({ ...f, host: e.target.value }))}
                spellCheck={false}
                autoComplete="off"
              />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Port">
                <Input
                  type="number"
                  min={1}
                  max={65535}
                  value={form.port}
                  onChange={(e) => setForm((f) => ({ ...f, port: Number(e.target.value) || 465 }))}
                />
              </Field>
              <Field label="TLS mode">
                <Select
                  value={form.tlsMode}
                  onChange={(e) => setForm((f) => ({ ...f, tlsMode: e.target.value }))}
                >
                  <option value="tls">Implicit TLS (SMTPS, port 465)</option>
                  <option value="starttls">STARTTLS (port 587)</option>
                  <option value="none">None (not recommended)</option>
                </Select>
              </Field>
            </div>
            <Field label="SMTP username" hint="Usually the full email address of the sending account.">
              <Input
                value={form.username}
                placeholder="you@gmail.com"
                onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                spellCheck={false}
                autoComplete="off"
              />
            </Field>
            <Field
              label="SMTP password / app password"
              hint={info.passwordConfigured && !passwordTouched ? "Configured and encrypted. Leave blank to keep the current password." : "Encrypted before saving; never logged or sent to the frontend."}
            >
              <PasswordInput
                value={form.password ?? ""}
                placeholder={info.passwordConfigured ? "********" : "App password"}
                autoComplete="new-password"
                onChange={(e) => {
                  setForm((f) => ({ ...f, password: e.target.value }));
                  setPasswordTouched(true);
                }}
              />
            </Field>
          </div>
        ) : (
          <div className="rounded-lg border border-border bg-surface-muted px-3.5 py-2.5 text-[12.5px] text-muted-foreground">
            Server <span className="font-mono text-foreground">{info.host}:{info.port}</span> - mode {info.tlsMode} -
            password {info.passwordConfigured ? "configured" : "not set"}.
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="Sender email" hint="Must match the account or allowed sender of the SMTP server.">
            <Input
              type="email"
              value={form.senderEmail}
              placeholder="you@gmail.com"
              onChange={(e) => setForm((f) => ({ ...f, senderEmail: e.target.value }))}
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <Field label="Sender display name">
            <Input
              value={form.senderName}
              placeholder="NEXLOCK"
              onChange={(e) => setForm((f) => ({ ...f, senderName: e.target.value }))}
            />
          </Field>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" loading={busy} onClick={save}>
            <Save className="h-4 w-4" /> Save SMTP settings
          </Button>
          <Button variant="secondary" loading={testing} onClick={test} disabled={!configured}>
            <Send className="h-4 w-4" /> Send test email
          </Button>
          {!configured ? (
            <span className="text-[12px] text-muted-foreground">Save complete settings before sending a test.</span>
          ) : null}
          <Button
            variant="ghost"
            size="sm"
            className="ml-auto"
            onClick={async () => {
              try {
                applyInfo(await api.getSmtpSettings());
              } catch (e) {
                setError(errorMessage(e));
              }
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" /> Reload
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// About card
// ---------------------------------------------------------------------------

function AboutCard() {
  const [info, setInfo] = React.useState<SystemInfo | null>(null);

  React.useEffect(() => {
    api
      .systemInfo()
      .then(setInfo)
      .catch(() => undefined);
  }, []);

  const rows: [string, string][] = info
    ? [
        ["NEXLOCK version", info.appVersion],
        ["Operating system", `${info.osName} ${info.osVersion}`.trim()],
        ["WebView2 runtime", info.webview2Version ?? "Not detected"],
        ["Data directory", info.dataDir],
        ["Local database", info.dbPath],
        ["Protection agent", info.agentPath],
      ]
    : [];

  return (
    <Card id="sec-about" className="scroll-mt-2">
      <CardHeader
        icon={<Info className="h-[18px] w-[18px]" />}
        title="About NEXLOCK"
        description="Version information, privacy, and security limitations"
      />
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 gap-x-6 gap-y-2 text-[12.5px] sm:grid-cols-2">
          {rows.map(([label, value]) => (
            <div key={label} className="min-w-0">
              <div className="text-muted-foreground">{label}</div>
              <div className="break-all font-mono text-[12px] text-foreground" data-selectable>
                {value}
              </div>
            </div>
          ))}
          {!info ? <div className="text-muted-foreground">Loading system information...</div> : null}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded-xl border border-border p-4">
            <div className="text-[13px] font-semibold text-foreground">Privacy</div>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-muted-foreground">
              NEXLOCK is local-first. Your master password, PIN, Google Authenticator secret, recovery codes, SMTP
              password, activity log, and protection settings are stored only on this computer. Passwords and PINs are
              hashed with Argon2id; secrets are encrypted with AES-256-GCM using a key protected by Windows DPAPI for
              your Windows user. Nothing is sent anywhere unless you configure SMTP email delivery or explicitly sign in
              to an optional cloud sync server.
            </p>
          </div>
          <div className="rounded-xl border border-border p-4">
            <div className="text-[13px] font-semibold text-foreground">Security model and limitations</div>
            <ul className="mt-1.5 space-y-1.5 text-[12.5px] leading-relaxed text-muted-foreground list-disc pl-4">
              <li>
                NEXLOCK is a user-mode application lock. It closes protected apps and asks for credentials, but it is
                not a substitute for Windows account security or full disk encryption.
              </li>
              <li>
                The standard agent cannot stop elevated processes, processes of other Windows users, or someone with
                administrator rights who stops the agent. Install the optional elevated agent task for coverage of
                elevated apps.
              </li>
              <li>Changing the database, system clock, or NEXLOCK files from an administrator account is outside its control.</li>
              <li>
                Intruder webcam capture runs locally when enabled and a Windows camera is available; captured photos
                stay encrypted in your local data folder, and if SMTP is configured they are emailed directly to your
                registered address on failed unlock alerts.
              </li>
              <li>Google Authenticator codes are verified completely offline. Keep your phone's clock accurate.</li>
              <li>Email delivery depends on your SMTP provider; verification and recovery need email configured.</li>
            </ul>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-surface-muted px-4 py-3">
          <div className="flex items-center gap-2.5">
            <Heart className="h-4 w-4 shrink-0 text-accent" />
            <div>
              <div className="text-[13px] font-medium text-foreground">Support NEXLOCK</div>
              <div className="text-[12px] text-muted-foreground">
                Enjoying NEXLOCK? You can support ongoing development on Ko-fi.
              </div>
            </div>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void api.openSupportUrl().catch((e) => toast.error(errorMessage(e)))}
          >
            Support me on Ko-fi <ExternalLink className="h-3.5 w-3.5" />
          </Button>
        </div>

        <div className="text-[12px] text-muted-foreground">
          NEXLOCK is provided as-is without warranty. See the project documentation (docs/SECURITY.md) for the full
          threat model and authentication matrix.
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Intruder webcam capture panel + encrypted viewer
// ---------------------------------------------------------------------------

function IntruderCapturePanel({
  settings,
  smtpConfigured,
  onPatch,
}: {
  settings: AppSettings;
  smtpConfigured: boolean;
  onPatch: <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => void;
}) {
  const [hasCamera, setHasCamera] = React.useState<boolean | null>(null);
  const [captures, setCaptures] = React.useState<IntruderCapture[]>([]);
  const [testing, setTesting] = React.useState(false);
  const [testingEmail, setTestingEmail] = React.useState(false);
  const [viewerOpen, setViewerOpen] = React.useState(false);
  const [previews, setPreviews] = React.useState<Record<string, string>>({});
  const [loadingPreviews, setLoadingPreviews] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);

  const loadMeta = React.useCallback(async () => {
    try {
      const [cam, list] = await Promise.all([api.cameraAvailable(), api.intruderCaptures()]);
      setHasCamera(cam);
      setCaptures(list);
    } catch {
      // ignore if session locked or camera query unsupported
    }
  }, []);

  React.useEffect(() => {
    void loadMeta();
  }, [loadMeta]);

  const openViewer = async () => {
    setViewerOpen(true);
    setLoadingPreviews(true);
    try {
      const list = await api.intruderCaptures();
      setCaptures(list);
      const entries = await Promise.all(
        list.map(async (c) => {
          try {
            const url = await api.intruderCaptureData(c.id);
            return [c.id, url] as const;
          } catch {
            return null;
          }
        }),
      );
      const next: Record<string, string> = {};
      for (const pair of entries) {
        if (pair) next[pair[0]] = pair[1];
      }
      setPreviews(next);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setLoadingPreviews(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    try {
      const created = await api.intruderCaptureTest();
      toast.success("Test camera capture saved and encrypted.");
      await loadMeta();
      const url = await api.intruderCaptureData(created.id);
      setPreviews((prev) => ({ ...prev, [created.id]: url }));
      setViewerOpen(true);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setTesting(false);
    }
  };

  const runTestEmailAlert = async () => {
    setTestingEmail(true);
    try {
      const res = await api.intruderCaptureTestEmail();
      if (res.emailSent) {
        toast.success("Test photo captured and emailed via SMTP.");
      } else {
        toast.error(`Photo captured, but email failed${res.emailError ? `: ${res.emailError}` : "."}`);
      }
      await loadMeta();
      const url = await api.intruderCaptureData(res.capture.id);
      setPreviews((prev) => ({ ...prev, [res.capture.id]: url }));
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setTestingEmail(false);
    }
  };

  const removeOne = async (id: string) => {
    try {
      await api.intruderCaptureDelete(id);
      setCaptures((prev) => prev.filter((c) => c.id !== id));
      setPreviews((prev) => {
        const copy = { ...prev };
        delete copy[id];
        return copy;
      });
      toast.success("Capture deleted.");
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  const clearAll = async () => {
    setClearing(true);
    try {
      await api.intruderCapturesClear();
      setCaptures([]);
      setPreviews({});
      toast.success("All captures cleared.");
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setClearing(false);
    }
  };

  return (
    <>
      <div className="mt-2 rounded-lg border border-border bg-surface-muted px-3.5 py-3">
        <div className="flex items-start gap-2.5">
          <Camera className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[13px] font-medium text-foreground">Intruder webcam capture</div>
              <div className="flex flex-wrap items-center gap-1.5">
                {hasCamera !== null ? (
                  <Badge variant={hasCamera ? "success" : "warning"}>
                    {hasCamera ? "Camera detected" : "No camera found"}
                  </Badge>
                ) : null}
                <Badge variant={smtpConfigured ? "success" : "neutral"}>
                  {smtpConfigured ? "SMTP photo email ready" : "SMTP not configured"}
                </Badge>
              </div>
            </div>
            <div className="mt-0.5 text-[12px] leading-relaxed text-muted-foreground">
              When failed unlock attempts reach your threshold (default: 5), NEXLOCK briefly raises screen brightness
              and flashes pure white for a fast snapshot, stores it encrypted locally, and emails it via your
              configured SMTP server.
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              <span className="text-[12.5px] text-foreground">Enable intruder capture</span>
              <Switch
                checked={settings.intruderCaptureEnabled}
                onCheckedChange={(v) => onPatch("intruderCaptureEnabled", v)}
                aria-label="Enable intruder capture"
              />
              <span className="ml-2 text-[12px] text-muted-foreground">after</span>
              <Input
                type="number"
                min={1}
                max={20}
                className="w-[64px]"
                value={settings.intruderCaptureThreshold}
                onChange={(e) =>
                  onPatch("intruderCaptureThreshold", Math.max(1, Math.min(20, Number(e.target.value) || 1)))
                }
                aria-label="Failed attempts before intruder capture"
              />
              <span className="text-[12px] text-muted-foreground">failed attempts, keep max</span>
              <Input
                type="number"
                min={1}
                max={100}
                className="w-[68px]"
                value={settings.intruderRetentionLimit}
                onChange={(e) =>
                  onPatch("intruderRetentionLimit", Math.max(1, Math.min(100, Number(e.target.value) || 1)))
                }
                aria-label="Maximum intruder captures to keep"
              />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Button variant="secondary" size="sm" loading={testing} onClick={runTest}>
                <Camera className="h-3.5 w-3.5" /> Test camera
              </Button>
              <Button
                variant="secondary"
                size="sm"
                loading={testingEmail}
                disabled={!smtpConfigured}
                title={smtpConfigured ? "Capture a flash photo and email it via SMTP" : "Configure SMTP first"}
                onClick={runTestEmailAlert}
              >
                <Send className="h-3.5 w-3.5" /> Test email alert
              </Button>
              <Button variant="secondary" size="sm" onClick={() => void openViewer()}>
                <Eye className="h-3.5 w-3.5" /> View captures ({captures.length})
              </Button>
            </div>
          </div>
        </div>
      </div>

      <Dialog
        open={viewerOpen}
        onOpenChange={setViewerOpen}
        title="Intruder captures"
        description="Photos captured locally on failed unlock thresholds. Stored encrypted on this PC."
        footer={
          <div className="flex w-full items-center justify-between gap-2">
            {captures.length > 0 ? (
              <Button variant="secondary" size="sm" loading={clearing} onClick={clearAll}>
                <Trash2 className="h-3.5 w-3.5" /> Clear all
              </Button>
            ) : (
              <span />
            )}
            <Button variant="primary" size="sm" onClick={() => setViewerOpen(false)}>
              Close
            </Button>
          </div>
        }
      >
        {loadingPreviews ? (
          <div className="flex items-center justify-center py-10">
            <Spinner />
          </div>
        ) : captures.length === 0 ? (
          <div className="py-6 text-center text-[13px] text-muted-foreground">
            No intruder captures have been recorded yet.
          </div>
        ) : (
          <div className="grid max-h-[60vh] grid-cols-1 gap-3 overflow-y-auto pr-1 sm:grid-cols-2">
            {captures.map((c) => (
              <div key={c.id} className="overflow-hidden rounded-lg border border-border bg-surface-muted">
                {previews[c.id] ? (
                  <img
                    src={previews[c.id]}
                    alt={`Intruder capture at ${c.capturedAt}`}
                    className="h-40 w-full object-cover bg-black"
                  />
                ) : (
                  <div className="flex h-40 items-center justify-center text-[12px] text-muted-foreground">
                    Preview unavailable
                  </div>
                )}
                <div className="flex items-start justify-between gap-2 p-2.5">
                  <div className="min-w-0">
                    <div className="truncate text-[12.5px] font-medium text-foreground">
                      {formatDateTime(c.capturedAt)}
                    </div>
                    <div className="truncate text-[11.5px] text-muted-foreground">{c.reason}</div>
                    <div className="text-[11px] text-muted-foreground">{Math.max(1, Math.round(c.sizeBytes / 1024))} KB</div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void removeOne(c.id)}
                    aria-label="Delete capture"
                  >
                    <Trash2 className="h-3.5 w-3.5 text-danger" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Dialog>
    </>
  );
}
