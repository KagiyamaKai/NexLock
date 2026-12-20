---
title: Frontend
tags:
  - nexlock
  - frontend
---

# Frontend (`src/`)

Part of [[00 Home]]. React 18 + TypeScript (strict) + Vite 6 + Tailwind CSS v4
+ Radix primitives + Lucide icons + sonner toasts.

## Structure

```
src/
  main.tsx            React root
  App.tsx             window mode, bootstrap, views, deep links, events, theme
  index.css           Tailwind v4 tokens, dark mode, accents, scrollbars
  lib/
    api.ts            typed invoke wrappers + errorMessage()
    types.ts          camelCase DTO interfaces
    utils.ts          cn, date formatting, event labels, categories
    theme.ts          applyTheme(publicSettings) -> dark/accent/reduce-motion
    useReauth.tsx     hook + dialog for re-authentication
  components/
    ui.tsx            component library
    Sidebar.tsx       navigation, collapse, status, offline pill
    AppIcon.tsx       cached app icon loader
    RecoveryCodes.tsx one-time codes panel
    MfaEnrollDialog.tsx QR + key + 6-digit confirm + recovery codes
    CloudSyncCard.tsx cloud sync settings/status
  screens/            13 screens (see Screens)
```

## View flow in `App.tsx`

1. If window label is `lock-prompt` -> render `LockPrompt` only.
2. Otherwise `MainApp` bootstraps (`bootstrap` command) and picks a view:
   - no account -> Onboarding (register)
   - account exists -> Unlock
   - deep link `verify-email` -> verify + onboarding verify view
   - deep link `recovery` -> Recovery with `initialFlow`
   - unlocked -> Sidebar + current page
3. Session expiry detected during polling -> back to Unlock with a toast.
4. Deep links: `nexlock://verify-email/<token>`, `nexlock://recovery/<token>`,
   `nexlock://email-change/<token>`.
5. Events listened: `deep-link`, `cloud-sync`.

## Polling (cheap local reads only)

- Dashboard: 4 s (`dashboard`).
- Applications: 5 s (`list_apps`).
- Protection: 2 s (`agent_status`).
- Lock prompt: 700 ms (`agent_get_pending`).
- App shell: 15 s (`unread_notifications`, `cloud_status`, `dashboard`).
- Cloud status events update the sidebar offline pill immediately.

## Rules followed

- No secrets in `localStorage`/`sessionStorage`; theme preferences live in the
  backend `settings` table.
- Every button is wired to a real command; no fake controls.
- Icons are Lucide only; no emojis.
- Strict TypeScript (`noUnusedLocals`, `noUnusedParameters`); `npm run build`
  runs `tsc --noEmit` then Vite.

Related: [[Screens]] · [[UI Design System]] · [[Tauri Shell]]
