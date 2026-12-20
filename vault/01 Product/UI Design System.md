---
title: UI Design System
tags:
  - nexlock
  - product
  - frontend
---

# UI Design System

Part of [[00 Home]]. Formal spec: `docs/UI_UX.md`. Tokens live in
`src/index.css` (Tailwind v4 `@theme inline` + CSS variables).

## Palette

| Token | Light | Dark |
| --- | --- | --- |
| Background | `#F5F5F5` | `#171717` |
| Surface | `#FFFFFF` | `#202020` |
| Foreground | `#171717` | `#F5F5F5` |
| Muted foreground | `#737373` | `#A3A3A3` |
| Border | `#E5E5E5` | `#333333` |
| Accent (Blue, default) | `#2563EB` | `#60A5FA` |
| Success | `#16A34A` | `#4ADE80` |
| Warning | `#D97706` | `#FBBF24` |
| Danger | `#DC2626` | `#F87171` |

Accent variants selectable in Settings > Appearance: Blue, Indigo, Teal,
Violet, Slate (`data-accent` on `<html>`, `.dark[data-accent=...]` overrides).

## Typography & shape

- Font: **Segoe UI Variable Text**, fallback Segoe UI / system-ui.
- Monospace: Cascadia Mono, Consolas (paths, codes, keys).
- Radii: 8-12 px (`rounded-lg`, `rounded-xl`). No gradients, no heavy shadows.
- Icons: **Lucide React only**. No emojis anywhere in the UI.

## Theme

- `light` / `dark` / `system`, persisted in `settings` and applied by
  `src/lib/theme.ts` (`applyTheme`) to `<html>`: toggles `.dark`,
  `data-accent`, `.reduce-motion`.
- The lock-prompt window and the main window both read public settings through
  the `bootstrap` command, so the theme applies before sign-in.

## Components (`src/components/ui.tsx`)

Button, Input, Textarea, Label, Field, PasswordInput, Select, Card,
CardHeader, CardContent, Badge, SeverityBadge, Switch, SettingRow, Dialog
(Radix), Tabs (Radix), Tooltip (Radix), Spinner, PageSpinner, Alert,
EmptyState, PageHeader, StatusTile, CopyButton, CodeInput (6 digits),
PasswordStrengthMeter (via `password_strength` command), ConfirmDialog,
ReauthDialog.

Other components:

- `Sidebar.tsx` - nav, logo mark, collapse, protection pill, offline pill.
- `AppIcon.tsx` - loads PNG icon via `app_icon_data` with cache.
- `RecoveryCodes.tsx` - blurred-until-revealed codes, copy, download `.txt`.
- `MfaEnrollDialog.tsx` - QR SVG, manual key, 6-digit confirmation, one-time
  recovery codes.
- `CloudSyncCard.tsx` - cloud status, server URL, sign in/register, counts,
  Sync now, Sign out, queue and inbox tables.

## Accessibility

- Visible focus ring (`:focus-visible` with `--ring`).
- Dialogs via Radix (Esc closes, focus trap, labelled titles/descriptions).
- `aria-label`s on icon-only buttons and switches.
- Text selection disabled on chrome, enabled on inputs and `[data-selectable]`.

Related: [[Screens]] · [[Frontend]]
