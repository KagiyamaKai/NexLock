import * as React from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { Check, Copy, Eye, EyeOff, Loader2, X } from "lucide-react";
import { api, errorMessage } from "@/lib/api";
import type { PasswordStrength, ReauthInput } from "@/lib/types";
import { cn, methodLabel } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Button
// ---------------------------------------------------------------------------

type ButtonVariant = "primary" | "secondary" | "ghost" | "destructive" | "outline";
type ButtonSize = "sm" | "md" | "lg" | "icon";

const buttonVariants: Record<ButtonVariant, string> = {
  primary: "bg-accent text-accent-foreground hover:opacity-90 border border-transparent",
  secondary: "bg-surface text-foreground border border-border hover:bg-surface-muted",
  outline: "bg-transparent text-foreground border border-border hover:bg-surface-muted",
  ghost: "bg-transparent text-foreground hover:bg-surface-muted border border-transparent",
  destructive: "bg-danger text-white hover:opacity-90 border border-transparent",
};

const buttonSizes: Record<ButtonSize, string> = {
  sm: "h-8 px-3 text-[13px] gap-1.5",
  md: "h-9 px-4 text-[13.5px] gap-2",
  lg: "h-10 px-5 text-sm gap-2",
  icon: "h-9 w-9 p-0",
};

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant = "secondary", size = "md", loading, disabled, children, ...props },
  ref,
) {
  return (
    <button
      ref={ref}
      type="button"
      disabled={disabled || loading}
      className={cn(
        "inline-flex items-center justify-center rounded-lg font-medium transition-colors duration-150 select-none whitespace-nowrap",
        "disabled:opacity-50 disabled:pointer-events-none",
        buttonVariants[variant],
        buttonSizes[size],
        className,
      )}
      {...props}
    >
      {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
      {children}
    </button>
  );
});

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className, ...props }, ref) {
    return (
      <input
        ref={ref}
        className={cn(
          "h-9 w-full rounded-lg border border-border bg-surface px-3 text-[13.5px] text-foreground placeholder:text-muted-foreground/70",
          "focus:border-accent focus:outline-none focus:ring-2 focus:ring-[var(--ring)] disabled:opacity-50",
          className,
        )}
        {...props}
      />
    );
  },
);

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(function Textarea({ className, ...props }, ref) {
  return (
    <textarea
      ref={ref}
      className={cn(
        "w-full rounded-lg border border-border bg-surface px-3 py-2 text-[13.5px] text-foreground placeholder:text-muted-foreground/70",
        "focus:border-accent focus:outline-none focus:ring-2 focus:ring-[var(--ring)] disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
});

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn("block text-[12.5px] font-medium text-foreground mb-1.5", className)} {...props} />;
}

export function Field({
  label,
  hint,
  error,
  children,
  className,
}: {
  label?: string;
  hint?: string;
  error?: string | null;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("space-y-0", className)}>
      {label ? <Label>{label}</Label> : null}
      {children}
      {error ? <p className="mt-1.5 text-xs text-danger">{error}</p> : null}
      {!error && hint ? <p className="mt-1.5 text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export const PasswordInput = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(function PasswordInput({ className, ...props }, ref) {
  const [show, setShow] = React.useState(false);
  return (
    <div className="relative">
      <input
        ref={ref}
        type={show ? "text" : "password"}
        className={cn(
          "h-9 w-full rounded-lg border border-border bg-surface pl-3 pr-10 text-[13.5px] text-foreground placeholder:text-muted-foreground/70",
          "focus:border-accent focus:outline-none focus:ring-2 focus:ring-[var(--ring)] disabled:opacity-50",
          className,
        )}
        {...props}
      />
      <button
        type="button"
        tabIndex={-1}
        aria-label={show ? "Hide" : "Show"}
        onClick={() => setShow((s) => !s)}
        className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-muted-foreground hover:text-foreground"
      >
        {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
      </button>
    </div>
  );
});

export const Select = React.forwardRef<
  HTMLSelectElement,
  React.SelectHTMLAttributes<HTMLSelectElement>
>(function Select({ className, children, ...props }, ref) {
  return (
    <select
      ref={ref}
      className={cn(
        "h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-[13.5px] text-foreground",
        "focus:border-accent focus:outline-none focus:ring-2 focus:ring-[var(--ring)] disabled:opacity-50",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );
});

// ---------------------------------------------------------------------------
// Card / Badge
// ---------------------------------------------------------------------------

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("rounded-xl border border-border bg-surface", className)}
      {...props}
    />
  );
}

export function CardHeader({
  title,
  description,
  action,
  icon,
  className,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  icon?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex items-start justify-between gap-4 px-5 pt-5 pb-3", className)}>
      <div className="flex items-start gap-3 min-w-0">
        {icon ? <div className="mt-0.5 text-muted-foreground">{icon}</div> : null}
        <div className="min-w-0">
          <h3 className="text-[15px] font-semibold text-foreground">{title}</h3>
          {description ? <p className="mt-0.5 text-[12.5px] text-muted-foreground">{description}</p> : null}
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("px-5 pb-5", className)} {...props} />;
}

type BadgeVariant = "neutral" | "accent" | "success" | "warning" | "danger";

const badgeVariants: Record<BadgeVariant, string> = {
  neutral: "bg-surface-muted text-muted-foreground border-border",
  accent: "bg-accent-soft text-accent border-transparent",
  success: "bg-success/10 text-success border-transparent",
  warning: "bg-warning/10 text-warning border-transparent",
  danger: "bg-danger/10 text-danger border-transparent",
};

export function Badge({
  variant = "neutral",
  className,
  children,
}: {
  variant?: BadgeVariant;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11.5px] font-medium leading-5",
        badgeVariants[variant],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const variant: BadgeVariant =
    severity === "critical" ? "danger" : severity === "warning" ? "warning" : "neutral";
  return <Badge variant={variant}>{severity.charAt(0).toUpperCase() + severity.slice(1)}</Badge>;
}

// ---------------------------------------------------------------------------
// Switch
// ---------------------------------------------------------------------------

export function Switch({
  checked,
  onCheckedChange,
  disabled,
  id,
  "aria-label": ariaLabel,
}: {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  disabled?: boolean;
  id?: string;
  "aria-label"?: string;
}) {
  return (
    <SwitchPrimitive.Root
      id={id}
      aria-label={ariaLabel}
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border border-transparent transition-colors",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ring)]",
        checked ? "bg-accent" : "bg-border",
        disabled && "opacity-50 cursor-not-allowed",
      )}
    >
      <SwitchPrimitive.Thumb
        className={cn(
          "block h-4 w-4 rounded-full bg-white shadow-sm transition-transform",
          checked ? "translate-x-[18px]" : "translate-x-[2px]",
        )}
      />
    </SwitchPrimitive.Root>
  );
}

export function SettingRow({
  title,
  description,
  badge,
  children,
}: {
  title: string;
  description?: string;
  badge?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-2.5 border-b border-border py-3.5 last:border-b-0 sm:flex-row sm:items-center sm:justify-between sm:gap-6">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[13.5px] font-medium text-foreground">{title}</span>
          {badge}
        </div>
        {description ? (
          <div className="mt-0.5 text-[12.5px] leading-relaxed text-muted-foreground">{description}</div>
        ) : null}
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-2 sm:justify-end">{children}</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Dialog
// ---------------------------------------------------------------------------

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  className,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  children?: React.ReactNode;
  footer?: React.ReactNode;
  className?: string;
}) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-black/35 animate-in" />
        <DialogPrimitive.Content
          className={cn(
            "fixed left-1/2 top-1/2 z-50 w-[calc(100vw-48px)] max-w-[480px] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border bg-surface p-5 animate-in",
            "max-h-[calc(100vh-64px)] overflow-y-auto",
            className,
          )}
        >
          <div className="flex items-start justify-between gap-4 mb-4">
            <div>
              <DialogPrimitive.Title className="text-[16px] font-semibold text-foreground">
                {title}
              </DialogPrimitive.Title>
              {description ? (
                <DialogPrimitive.Description className="mt-1 text-[12.5px] text-muted-foreground">
                  {description}
                </DialogPrimitive.Description>
              ) : null}
            </div>
            <DialogPrimitive.Close className="rounded-md p-1 text-muted-foreground hover:bg-surface-muted hover:text-foreground">
              <X className="h-4 w-4" />
            </DialogPrimitive.Close>
          </div>
          {children}
          {footer ? <div className="mt-5 flex justify-end gap-2">{footer}</div> : null}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

export const Tabs = TabsPrimitive.Root;
export const TabsList = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.List>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>
>(function TabsList({ className, ...props }, ref) {
  return (
    <TabsPrimitive.List
      ref={ref}
      className={cn("inline-flex items-center gap-1 rounded-lg bg-surface-muted p-1 border border-border", className)}
      {...props}
    />
  );
});
export const TabsTrigger = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>
>(function TabsTrigger({ className, ...props }, ref) {
  return (
    <TabsPrimitive.Trigger
      ref={ref}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[12.5px] font-medium text-muted-foreground transition-colors",
        "data-[state=active]:bg-surface data-[state=active]:text-foreground data-[state=active]:border data-[state=active]:border-border",
        "hover:text-foreground disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
});
export const TabsContent = TabsPrimitive.Content;

// ---------------------------------------------------------------------------
// Tooltip
// ---------------------------------------------------------------------------

export function TooltipProvider({ children }: { children: React.ReactNode }) {
  return <TooltipPrimitive.Provider delayDuration={300}>{children}</TooltipPrimitive.Provider>;
}

export function Tooltip({ content, children }: { content: React.ReactNode; children: React.ReactNode }) {
  if (!content) return <>{children}</>;
  return (
    <TooltipPrimitive.Root>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          sideOffset={6}
          className="z-50 max-w-xs rounded-md border border-border bg-surface px-2.5 py-1.5 text-xs text-foreground shadow-sm animate-in"
        >
          {content}
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}

// ---------------------------------------------------------------------------
// Feedback helpers
// ---------------------------------------------------------------------------

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("h-4 w-4 animate-spin text-muted-foreground", className)} />;
}

export function PageSpinner() {
  return (
    <div className="flex items-center justify-center py-20">
      <Spinner className="h-6 w-6" />
    </div>
  );
}

export function Alert({
  variant = "danger",
  children,
  className,
}: {
  variant?: "danger" | "warning" | "info" | "success";
  children: React.ReactNode;
  className?: string;
}) {
  const styles: Record<string, string> = {
    danger: "border-danger/30 bg-danger/10 text-danger",
    warning: "border-warning/30 bg-warning/10 text-warning",
    info: "border-border bg-surface-muted text-muted-foreground",
    success: "border-success/30 bg-success/10 text-success",
  };
  return (
    <div className={cn("rounded-lg border px-3.5 py-2.5 text-[12.5px] leading-relaxed", styles[variant], className)}>
      {children}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center py-12 px-6 text-center">
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-surface-muted text-muted-foreground border border-border">
        {icon}
      </div>
      <div className="text-[14px] font-medium text-foreground">{title}</div>
      {description ? <div className="mt-1 max-w-sm text-[12.5px] text-muted-foreground">{description}</div> : null}
      {action ? <div className="mt-4 flex items-center gap-2">{action}</div> : null}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-4 mb-5">
      <div>
        <h1 className="text-[22px] font-semibold leading-tight text-foreground">{title}</h1>
        {description ? <p className="mt-1 text-[13px] text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex items-center gap-2 shrink-0 pt-1">{actions}</div> : null}
    </div>
  );
}

export function StatusTile({
  icon,
  label,
  value,
  sub,
  tone = "neutral",
}: {
  icon: React.ReactNode;
  label: string;
  value: React.ReactNode;
  sub?: string;
  tone?: "neutral" | "success" | "warning" | "danger" | "accent";
}) {
  const toneClass: Record<string, string> = {
    neutral: "text-muted-foreground",
    success: "text-success",
    warning: "text-warning",
    danger: "text-danger",
    accent: "text-accent",
  };
  return (
    <Card className="p-4">
      <div className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
        <span className={toneClass[tone]}>{icon}</span>
        <span>{label}</span>
      </div>
      <div className="mt-2 text-[18px] font-semibold leading-snug text-foreground break-words">{value}</div>
      {sub ? <div className="mt-1 text-[12px] text-muted-foreground">{sub}</div> : null}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Copy button
// ---------------------------------------------------------------------------

export function CopyButton({
  value,
  label = "Copy",
  className,
}: {
  value: string;
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = React.useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      className={className}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          // Clipboard can be unavailable in some webview contexts.
        }
      }}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "Copied" : label}
    </Button>
  );
}

// ---------------------------------------------------------------------------
// CodeInput (6 digits)
// ---------------------------------------------------------------------------

export function CodeInput({
  value,
  onChange,
  length = 6,
  disabled,
  autoFocus,
  onEnter,
}: {
  value: string;
  onChange: (value: string) => void;
  length?: number;
  disabled?: boolean;
  autoFocus?: boolean;
  onEnter?: () => void;
}) {
  const ref = React.useRef<HTMLInputElement>(null);
  const digits = value.replace(/\D/g, "").slice(0, length);
  return (
    <div
      className="relative inline-flex cursor-text items-center gap-2"
      onClick={() => ref.current?.focus()}
    >
      {Array.from({ length }).map((_, i) => (
        <div
          key={i}
          className={cn(
            "flex h-11 w-10 items-center justify-center rounded-lg border bg-surface font-mono text-[18px] font-medium text-foreground",
            i === digits.length && digits.length < length ? "border-accent ring-2 ring-[var(--ring)]" : "border-border",
            disabled && "opacity-50",
          )}
        >
          {digits[i] ?? ""}
        </div>
      ))}
      <input
        ref={ref}
        value={digits}
        disabled={disabled}
        autoFocus={autoFocus}
        inputMode="numeric"
        autoComplete="one-time-code"
        aria-label="Verification code"
        onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, length))}
        onKeyDown={(e) => {
          if (e.key === "Enter" && onEnter) onEnter();
        }}
        className="absolute inset-0 h-full w-full cursor-text opacity-0"
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Password strength meter
// ---------------------------------------------------------------------------

export function PasswordStrengthMeter({ password }: { password: string }) {
  const [strength, setStrength] = React.useState<PasswordStrength | null>(null);
  React.useEffect(() => {
    if (!password) {
      setStrength(null);
      return;
    }
    let cancelled = false;
    const t = setTimeout(() => {
      api
        .passwordStrength(password)
        .then((s) => {
          if (!cancelled) setStrength(s);
        })
        .catch(() => undefined);
    }, 120);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [password]);

  if (!password) return null;
  const score = strength?.score ?? 0;
  const colors = ["bg-danger", "bg-danger", "bg-warning", "bg-warning", "bg-success"];
  return (
    <div className="mt-2">
      <div className="flex gap-1">
        {[0, 1, 2, 3].map((i) => (
          <div
            key={i}
            className={cn("h-1 flex-1 rounded-full", i < Math.max(1, score) ? colors[score] : "bg-border")}
          />
        ))}
      </div>
      <div className="mt-1 flex items-start justify-between gap-3 text-[11.5px]">
        <span className="text-muted-foreground">{strength?.label ?? "Checking..."}</span>
        {strength && strength.suggestions.length > 0 ? (
          <span className="text-muted-foreground text-right">{strength.suggestions[0]}</span>
        ) : null}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Confirm dialog
// ---------------------------------------------------------------------------

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  destructive,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  confirmLabel?: string;
  destructive?: boolean;
  onConfirm: () => Promise<void> | void;
}) {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setError(null);
        onOpenChange(o);
      }}
      title={title}
      description={description}
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant={destructive ? "destructive" : "primary"}
            loading={busy}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await onConfirm();
                onOpenChange(false);
              } catch (e) {
                setError(errorMessage(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {error ? <Alert>{error}</Alert> : null}
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Re-authentication dialog
// ---------------------------------------------------------------------------

export function ReauthDialog({
  open,
  onOpenChange,
  title = "Confirm your identity",
  description = "Enter your credentials to continue. This action is sensitive.",
  confirmLabel = "Confirm",
  methods = ["password", "pin", "hello"],
  helloAvailable = true,
  mfaEnabled = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title?: string;
  description?: string;
  confirmLabel?: string;
  methods?: string[];
  helloAvailable?: boolean;
  mfaEnabled?: boolean;
  onConfirm: (reauth: ReauthInput) => Promise<void>;
}) {
  const available = methods.filter((m) => m !== "hello" || helloAvailable);
  const [method, setMethod] = React.useState<string>(available[0] ?? "password");
  const [credential, setCredential] = React.useState("");
  const [totp, setTotp] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const credRef = React.useRef<HTMLInputElement>(null);
  const focusCred = () => {
    requestAnimationFrame(() => credRef.current?.focus());
  };

  React.useEffect(() => {
    if (open) {
      setMethod(available[0] ?? "password");
      setCredential("");
      setTotp("");
      setError(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const submit = async () => {
    setError(null);
    if (method === "hello") {
      const ok = await api.verifyHelloNow().catch(() => false);
      if (!ok) {
        setError("Windows Hello verification was cancelled or failed.");
        return;
      }
    } else if (!credential.trim()) {
      setError(method === "pin" ? "Enter your PIN." : "Enter your password.");
      return;
    }
    if (mfaEnabled && totp.trim().length !== 6) {
      setError("Enter the 6-digit code from Google Authenticator.");
      return;
    }
    setBusy(true);
    try {
      await onConfirm({
        method: method as ReauthInput["method"],
        credential: method === "hello" ? "hello" : credential,
        totp: mfaEnabled ? totp.trim() : null,
      });
      onOpenChange(false);
    } catch (e) {
      setError(errorMessage(e));
      focusCred();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      description={description}
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={submit}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error ? <Alert>{error}</Alert> : null}
        {available.length > 1 ? (
          <Tabs value={method} onValueChange={(v) => { setMethod(v); focusCred(); }}>
            <TabsList className="w-full">
              {available.map((m) => (
                <TabsTrigger key={m} value={m} className="flex-1 justify-center">
                  {methodLabel(m)}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        ) : null}
        {method === "hello" ? (
          <Alert variant="info">
            Choose Confirm to verify with Windows Hello. Your PIN, fingerprint, or face is handled by Windows and
            never seen by NEXLOCK.
          </Alert>
        ) : (
          <Field label={method === "pin" ? "PIN" : "Master password"}>
            {method === "pin" ? (
              <Input
                ref={credRef}
                type="password"
                inputMode="numeric"
                autoFocus
                readOnly={busy}
                value={credential}
                onChange={(e) => setCredential(e.target.value.replace(/\D/g, "").slice(0, 12))}
                onKeyDown={(e) => e.key === "Enter" && !busy && submit()}
              />
            ) : (
              <PasswordInput
                ref={credRef}
                autoFocus
                readOnly={busy}
                value={credential}
                onChange={(e) => setCredential(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && !busy && submit()}
              />
            )}
          </Field>
        )}
        {mfaEnabled ? (
          <Field label="Google Authenticator code">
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
      </div>
    </Dialog>
  );
}
