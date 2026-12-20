# NEXLOCK - UI/UX Specification

## 1. Visual identity

Minimalist, modern, professional, clean, lightweight, distraction-free. A
native Windows 11 utility: neutral surfaces, one blue accent, thin borders,
rounded corners (8-12 px), no gradients, no heavy shadows, no emojis, no neon
or gaming styling. Every icon is a Lucide React icon at 16/18/20 px, stroke
1.75-2.

### Typography

- Family: `"Segoe UI Variable Text", "Segoe UI Variable", "Segoe UI", system-ui, sans-serif`.
- Page title 22 px / 600; section title 15 px / 600; body 13.5-14 px / 400;
  secondary 12.5 px / 400; captions 12 px; monospace (codes, paths, secrets):
  `"Cascadia Mono", "Consolas", monospace`.

### Color tokens (CSS variables)

| Token | Light | Dark |
| ----- | ----- | ---- |
| `--background` | `#F5F5F5` | `#171717` |
| `--surface` | `#FFFFFF` | `#202020` |
| `--surface-muted` | `#FAFAFA` | `#262626` |
| `--foreground` | `#171717` | `#F5F5F5` |
| `--muted-foreground` | `#737373` | `#A3A3A3` |
| `--border` | `#E5E5E5` | `#333333` |
| `--accent` | `#2563EB` | `#60A5FA` |
| `--accent-foreground` | `#FFFFFF` | `#0A0A0A` |
| `--success` | `#16A34A` | `#4ADE80` |
| `--warning` | `#D97706` | `#FBBF24` |
| `--danger` | `#DC2626` | `#F87171` |

Accent color preference (Settings > Appearance): Blue (default), Indigo, Teal,
Violet, Slate - applied by swapping `--accent` values. Status is never conveyed
by color alone: every status has an icon + text label.

### Shape & motion

- Radius: controls 8 px, cards 12 px, dialogs 12 px, pills full.
- Borders: 1 px `--border`; focus ring: 2 px accent at 35% alpha.
- Hover: background shifts one neutral step; active: accent-tinted 8%.
- Transitions: 120-150 ms ease; disabled entirely by "Reduce animations".
- No drop shadows except an optional subtle 1 px border for elevated popovers.

### Theme

- Light, Dark, System (follows Windows via `prefers-color-scheme`).
- Persisted in `settings` table through the backend; applied before first paint
  by reading the setting during bootstrap (fallback system).

## 2. Window & layout

- Main window: 1180 x 760 default, min 960 x 640, native Windows title bar and
  caption buttons (native feel, standard snap layouts). Title "NEXLOCK".
- Compact left sidebar:
  - Expanded 232 px, collapsed 64 px (icon-only + tooltips on hover/focus).
  - Top: NEXLOCK logo (inline SVG mark: rounded shield with lock glyph) + name.
  - Collapse toggle at the bottom (PanelLeftClose / PanelLeftOpen).
  - Nav items (Lucide): Dashboard `LayoutDashboard`, Applications `AppWindow`,
    Protection `ShieldCheck`, Authentication `Fingerprint`, Google MFA `Shield`,
    Activity Logs `History`, Notifications `Bell`, Settings `Settings`.
  - Active item: accent-tinted background, accent icon, left 2 px accent bar.
  - Notifications item shows an unread count badge.
  - Footer: protection status pill (Active / Paused) linking to Protection.
- Main content area: page header with title + short description on the left,
  page actions on the right; content grid with 20 px gap, 28 px padding.
- Scrollbars: thin, neutral.

## 3. Screens

### 3.1 Onboarding (first run)

Full-window centered card (440 px) on `--background`, stepper with 4 steps:

1. **Create account** - email, master password, confirm password, live strength
   meter (segments + label from Rust `password_strength`), validation messages,
   "Create account" button. Link "Already set up? Unlock".
2. **Verify email** - text with the registered address, 6-digit code input
   (six boxes, paste-aware), "Verify email" button, "Resend code (59s)"
   countdown, "Change email" link, "Open verification link" hint.
3. **Secure your account** - optional but recommended: set PIN, set up Google
   Authenticator (inline enrollment), enable Windows Hello. "Continue" and
   "Skip for now" (except email verification, which is mandatory).
4. **Done** - summary of enabled methods, "Open dashboard".

Registration enforces: valid email format, unique email, strong password.
Account is not marked verified until the code/link validates. Resend cooldown
60 s.

### 3.2 Unlock screen

Shown when the app opens and the session is locked. Card with logo, email,
method tabs (Password / PIN / Windows Hello if configured), input, "Unlock",
"Forgot password?" link. Lockout banner with remaining time after failed
attempts. Windows Hello triggers on tab selection.

### 3.3 Dashboard

- **Status card** (full width): icon + one of `Protection Active`,
  `Protection Paused`, `Authentication Required`, `Security Warning`, one-line
  explanation, primary button **Lock All Applications** (`Lock` icon; locks
  every protected app immediately, confirm dialog) and secondary "Open
  Protection".
- **Stat tiles** (grid, 3 x 2):
  - Protected applications (count) `ShieldCheck`
  - Unprotected applications (count) `AppWindow`
  - Authentication status (methods configured: Password, PIN, Hello) `Fingerprint`
  - Google MFA status (Enabled / Not set up) `Shield`
  - Windows Hello status (Available / Not available) `ScanFace`
  - Last security activity (relative time + event label) `History`
- **Recent security events** card: latest 5 events with severity icon, event
  label, description, relative time; "View all" link to Activity Logs.
- No charts.

### 3.4 Applications

- Header actions: "Scan installed apps" (secondary, `Radar`), "Add app..."
  (primary, `Plus`, native file dialog for `.exe`).
- Toolbar: search input (`Search`), category select (All + 7 categories),
  status filter (All / Protected / Unprotected / Disabled).
- Table/list rows: app icon (extracted, 28 px; fallback `AppWindow` glyph),
  name, publisher, path (truncated, tooltip full), category badge, protection
  switch (enabled), lock status badge (Locked / Unlocked / Disabled), row
  menu (`MoreHorizontal`): Details, Edit rules, Remove from protection.
- **Details sheet/dialog**: name, publisher, exe path, exe name, category
  selector, added date, path verification status, rules editor:
  - Require authentication when launching (default on)
  - Require authentication after Windows startup
  - Lock after inactivity (minutes, toggle)
  - Lock after timeout (minutes, toggle)
  - Schedule (days + time windows)
  - Custom rule note field
- **Scan installed apps dialog**: lists discovered Start Menu shortcuts,
  registry uninstall entries and desktop shortcuts with icon, name, publisher,
  path; search + category filter; multi-select; "Protect selected". Duplicates
  and NEXLOCK itself are excluded.
- Empty state: illustration-free Lucide `AppWindow` + text + "Add app..." and
  "Scan installed apps" buttons.

### 3.5 Protection

- Agent status card: Running/Stopped, elevated or standard, active profile,
  buttons "Pause protection" (requires reauth + MFA if enabled) / "Resume",
  "Lock all applications".
- Profiles card: list of profiles (Default, Work, Guest, custom), active radio,
  create/rename/delete (Default cannot be deleted), per-profile app rules.
- Guest mode toggle (switches to Guest profile: all protected apps locked,
  settings changes require authentication to leave).
- Scheduled protection summary (from rules).
- "How protection works" info card: user-mode monitor explanation, what is and
  is not enforced, administrator requirements, optional elevated agent button
  (`ShieldAlert` / info icon, no marketing claims).

### 3.6 Authentication

- Method cards: Master password (last changed, "Change password"), PIN
  (configured/not, "Set up PIN"/"Change PIN"/"Remove PIN"), Windows Hello
  (availability, "Enable"/"Disable", "Test"), Recovery codes (remaining
  count, "Manage").
- Change password dialog: current password, new password + strength, confirm;
  requires MFA code if MFA is enabled.
- PIN dialog: 4-12 digit input, confirm, no trivial patterns.
- Sessions card: active sessions (created, last seen, device label), "Revoke"
  and "Revoke all others".

### 3.7 Google MFA

- Status card: Enabled/Disabled, enrolled date, last verified, "Replace
  authenticator", "Disable MFA" (needs password/PIN + current TOTP).
- Enrollment wizard (when disabled): step 1 shows QR code (SVG from Rust),
  manual setup key with copy button, account name; step 2 six-digit input;
  "Enable MFA". After enabling, recovery codes are shown once (blurred until
  "Reveal", copy, download .txt, "I saved these codes").
- Recovery codes card: remaining count, "Regenerate recovery codes" (requires
  password/PIN + TOTP), history of generation dates.
- MFA verification history: recent TOTP verification events (success/failure)
  from security events.

### 3.8 Activity Logs

- Filters: search, event type multi-select, severity, date range; "Export"
  button (JSON or CSV via save dialog).
- Table: timestamp, event (label), description, severity badge, application.
- Pagination / virtualized list, newest first, empty state.

### 3.9 Notifications

- In-app list: unread indicator, title, description, time, mark all read.
- Email delivery log (type, recipient, status, time).
- Preferences (switches): Authentication alerts, Suspicious activity alerts,
  Recovery notifications, Application protection alerts; delivery channels:
  in-app, email. Saved to `notification_preferences`.

### 3.10 Settings

Sectioned page with left sub-navigation or stacked cards:

- **General**: Start with Windows, Minimize to tray, Default page, Language,
  Theme.
- **Appearance**: Light / Dark / System, Accent color swatches, Sidebar
  (expanded/collapsed default), Reduce animations.
- **Security**: Authentication timeout, Failed-attempt limit, Lockout duration,
  Recovery settings (code expiry, resend cooldown), "Require MFA for app
  unlock" toggle, Require reauth for sensitive changes.
- **MFA**: link/summary to Google MFA page, recovery codes.
- **Email & SMTP**: SMTP host, port, TLS mode, username, password (write-only,
  shows "Configured"), sender email, sender display name, "Send test email".
  Server-side validation; password never returned to the frontend.
- **Notifications**: link to preferences.
- **About**: version, Rust version, WebView2 version, privacy policy text,
  license, security information and limitations.

### 3.11 Recovery flow ("Forgot password?")

Card-based stepper:
1. Enter registered email -> "Send recovery code".
2. Enter 6-digit email code (resend countdown).
3. If MFA is enabled: enter Google Authenticator code OR "Use a recovery code".
4. New password + confirm + strength.
5. Success screen + "Sign in" button. All sessions revoked; notification email
   sent.

Emergency path: recovery code option when authenticator is lost; requires
verified email + recovery code; notifies registered email; MFA stays enabled;
cooldown notice. If neither authenticator nor recovery codes are available the
UI explains that local data reset requires OS-level access and is not a silent
bypass.

### 3.12 Change registered email

Settings > Authentication: requires current password/PIN + TOTP, new email,
then email verification code sent to the new address; old address gets a
notification email.

### 3.13 Lock-prompt window

Compact 420 x 380 window, topmost, centered, native title "NEXLOCK - <App>".
App icon + "<App> is locked", short text "Authenticate to open this
application". Method tabs (Password / PIN / Windows Hello if configured),
input, "Unlock" primary button, "Cancel" secondary. On success window closes
and the app starts. Wrong credential: inline error + remaining attempts.
Lockout: countdown. No navigation away.

## 4. Reusable components

`Button` (primary, secondary, ghost, destructive; sizes), `Input`, `Label`,
`Card`, `Badge` (neutral, accent, success, warning, danger), `Switch`,
`Select`, `Dialog`, `Sheet`, `Tabs`, `Tooltip`, `Table`, `EmptyState`,
`PageHeader`, `StatusTile`, `CodeInput` (6-digit), `PasswordInput` (show/hide),
`PasswordStrength`, `QrCode`, `Spinner`, `Toast` (sonner), `ConfirmDialog`.

## 5. Accessibility & polish

- Visible focus rings, keyboard-operable dialogs (Esc closes, Enter submits),
  labelled controls, minimum 4.5:1 text contrast in both themes.
- Native-feeling details: disable text selection on chrome, allow on values;
  copy buttons on paths, setup keys, codes; relative timestamps with full date
  tooltips; skeleton/spinner only for operations > 150 ms.
- No dead buttons: every control maps to a backend command; unavailable
  features show a clear disabled state with explanation.

---

## 6. As-built addendum

- The implemented screens follow sections 3.1-3.13. Cloud sync is an
  additional card in Settings (server URL, sign in / register, status badge,
  pending/failed/uploaded counts, Sync now, Sign out, expandable queue and
  downloaded inbox). A small "Cloud offline - changes queued" indicator
  appears in the sidebar only while signed in and unreachable; it never blocks
  local use.
- Sidebar collapse state persists through the `set_sidebar_collapsed` command;
  the sidebar shows a protection status line and unread notification badge.
- The lock-prompt window applies the persisted theme and polls the agent for
  the pending request while open.
- Intruder capture settings are shown disabled with an explicit "not available
  in this build" explanation; no camera access is performed.
- The email delivery log, notification preferences, SMTP configuration
  (write-only password), and activity log CSV/JSON export are implemented.
