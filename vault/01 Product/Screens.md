---
title: Screens
tags:
  - nexlock
  - product
  - frontend
---

# Screens

Part of [[00 Home]]. Implementation lives in `src/screens/` and
`src/components/` (see [[Frontend]]).

| # | Screen | Source | Highlights |
| --- | --- | --- | --- |
| 1 | Onboarding (4 steps) | `screens/Onboarding.tsx` | Create account -> verify email -> secure account (PIN / MFA / Hello) -> done |
| 2 | Unlock | `screens/Unlock.tsx` | Password / PIN / Hello tabs, optional TOTP, verify-email banner, Forgot password |
| 3 | Dashboard | `screens/Dashboard.tsx` | Status card, six summary tiles, recent events, Lock all |
| 4 | Applications | `screens/Applications.tsx` | List, search/filter, add `.exe`, scan dialog, details + rules dialog |
| 5 | Protection | `screens/Protection.tsx` | Agent status/controls, profiles, Guest mode, scheduled rules summary, honest explanation |
| 6 | Authentication | `screens/Authentication.tsx` | Password, PIN, Windows Hello, recovery link, email + change email, sessions |
| 7 | Google MFA | `screens/GoogleMfa.tsx` | Status + 30 s TOTP ring, enroll/replace/disable, recovery codes + history, MFA events |
| 8 | Activity Logs | `screens/ActivityLogs.tsx` | Counts, filters (search/type/severity/dates), expandable metadata, paging, CSV/JSON export |
| 9 | Notifications | `screens/Notifications.tsx` | In-app list + mark all read, preferences, email delivery log |
| 10 | Settings | `screens/Settings.tsx` | General, Appearance, Security, Email & SMTP, Cloud sync, Notifications link, About |
| 11 | Recovery (5 steps) | `screens/Recovery.tsx` | Email -> code -> authenticator/recovery code -> new password -> done |
| 12 | Change email | dialog in `Authentication.tsx` | Reauth (+TOTP) -> new email -> verify code sent to new address |
| 13 | Lock prompt (420x380) | `screens/LockPrompt.tsx` | App icon, method tabs, credential (+TOTP if required), lockout countdown |

## Navigation

Sidebar items (Lucide icons only, no emojis):

- Dashboard `LayoutDashboard`
- Applications `AppWindow`
- Protection `ShieldCheck`
- Authentication `Fingerprint`
- Google MFA `Shield`
- Activity Logs `History`
- Notifications `Bell` (unread badge)
- Settings `Settings`

The sidebar is collapsible (persisted), shows a protection status line and a
small **Cloud offline - changes queued** indicator only while signed in to
cloud sync and unreachable.

## Window modes

- Main window: 1180x760, hides to tray on close when "minimize to tray" is on.
- Lock prompt: a separate 420x380 window opened via `--lock-prompt` or the
  `lock-prompt` event; it polls `agent_get_pending` every 700 ms.

Related: [[UI Design System]] · [[Frontend]] · [[Protection Agent]]
