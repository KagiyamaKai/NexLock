---
title: Security Model
tags:
  - nexlock
  - security
---

# Security Model

Part of [[00 Home]]. Formal spec: `docs/SECURITY.md`.

## Protected assets

- Protected application launches (the main goal: require authentication before
  an app opens).
- Local account secrets: master password, PIN, TOTP secret, recovery codes,
  SMTP password, cloud tokens, security event history.
- Cloud account credentials (separate from the local master password).

## Trust boundaries

```mermaid
flowchart TB
    subgraph UserSession[Windows user session - trusted for local security]
        UI[React UI\nuntrusted display layer] -->|Tauri IPC| SHELL[NEXLOCK.exe\nsession + commands]
        PROMPT[Lock prompt\n420x380] -->|named pipe| AGENT[nexlock-agent.exe\nverifies credentials]
        SHELL --> CORE[nexlock-core]
        AGENT --> CORE
        CORE --> VAULT[key.bin DPAPI-wrapped DEK]
        CORE --> DB[(SQLite)]
    end
    subgraph Cloud[Optional cloud]
        BACKEND[nexlock-cloud] --> PG[(Neon PostgreSQL)]
    end
    SHELL -->|HTTPS JSON - non-secret events| BACKEND
    CORE -->|TLS SMTP| MAIL[SMTP provider]
```

- The **frontend is not trusted** with secrets storage: the Rust shell holds
  the only session token (memory), and all checks happen in `nexlock-core`.
- The **agent verifies unlock credentials itself**; the UI merely relays input.
- The **cloud backend** only ever receives an Argon2id hash of the separate
  cloud password and non-secret event payloads. See [[Secrets Handling]].

## Authentication principles

- Registration requires a valid email and strong password; email must be
  verified to use recovery and MFA enrollment.
- Normal unlock uses a primary credential (password, PIN, or Windows Hello);
  TOTP is optional per setting `require_mfa_for_unlock`.
- Email alone never disables MFA and never completes recovery without a second
  factor (TOTP or recovery code).
- Using a recovery code does **not** disable Google Authenticator.
- Normal unlocks never ask for an email code.
- Sensitive operations re-authenticate; see [[Authentication Matrix]].

## Rate limiting and lockout

| Action | Limit |
| --- | --- |
| Primary auth (password / PIN / Hello / TOTP) | Failed-attempt limit (default 5) -> lockout (default 5 min), configurable |
| TOTP verification | 5 failures / 5 min; replay rejected |
| Email code verification | 5 attempts per token, then invalidated |
| Resend verification / recovery email | 60 s cooldown (30-300 configurable) |
| Recovery | Cooldown between attempts; sessions revoked on success |

Lockouts persist in `authentication_attempts`, so restarting the app does not
reset them.

## Cryptography summary

See [[Cryptography]]. Highlights: Argon2id v19 (m=19456 KiB, t=2, p=1),
random DEK + pepper DPAPI-wrapped (CurrentUser), AES-256-GCM for secrets,
RFC 6238 TOTP with strict replay counter, salted SHA-256 recovery codes,
HMAC-SHA256 email codes with DPAPI pepper, SHA-256 link/session tokens,
constant-time comparisons.

## Recovery and emergency

1. **Authenticator available**: email -> email code -> TOTP -> new password ->
   sessions revoked -> notification email.
2. **Authenticator lost, recovery codes available**: email -> email code ->
   single-use recovery code -> new password; MFA stays enabled -> replace the
   authenticator afterwards.
3. **Both lost**: no unauthenticated bypass exists. The OS account owner can
   reset `%LOCALAPPDATA%\NEXLOCK`, which removes the account and protection -
   another reason NEXLOCK does not claim protection against local
   administrators.

Related: [[Authentication Matrix]] · [[Threat Model & Limitations]] · [[Secrets Handling]] · [[Offline-First Design]]
