---
title: Authentication Matrix
tags:
  - nexlock
  - security
  - reference
---

# Authentication Matrix

Part of [[00 Home]]. Implemented in `authentication_service::verify_reauth`
and the individual services; covered by `tests/security_flows.rs`.

| Operation | Required verification |
| --- | --- |
| Registration | Email format + unique + strong password (min 10 characters, common-word check) |
| Email verification | 6-digit code (or deep link); required before MFA enrollment and recovery |
| Initial MFA enrollment | Verified email + password reauth + valid TOTP confirmation |
| Normal app unlock | Primary auth: password, PIN, or Windows Hello. TOTP only if `require_mfa_for_unlock` is on |
| Unlock NEXLOCK dashboard | Primary auth |
| Change master password | Current password (+ TOTP if MFA enabled); revokes other sessions |
| Set / change PIN | Current password or PIN (+ TOTP if MFA enabled) |
| Remove PIN | Primary auth (+ TOTP if MFA enabled) |
| Enable / disable Windows Hello | Primary auth (+ TOTP if MFA enabled) |
| Password reset (recovery) | Email code + TOTP **or** single-use recovery code + new password; revokes all sessions |
| Change registered email | Primary auth (+ TOTP if MFA enabled) + verification of the new email |
| Disable Google MFA | Primary auth + current TOTP |
| Replace authenticator | Primary auth + current TOTP + confirmation of the new secret |
| Regenerate recovery codes | Primary auth + current TOTP |
| Pause protection / change security settings | Primary auth (+ TOTP if MFA enabled) |
| Change protection rules / enable, disable, remove app / switch profile | Re-auth dialog (+ TOTP if MFA enabled) |
| Use recovery code | Email code + recovery code (single-use); MFA stays enabled; notification sent |

## Re-authentication input (`ReauthInput`)

```ts
{ method: "password" | "pin" | "hello", credential: string, totp?: string | null }
```

`verify_reauth` checks the primary credential, then requires a fresh TOTP code
when MFA is enabled, then records the attempt and applies lockout rules.

## Rules that are easy to get wrong

- Email verification never enables MFA; MFA never verifies an email address.
- Email alone never disables MFA and never completes recovery.
- A recovery code use keeps MFA enabled and is logged.
- The cloud account password is separate from the local master password and
  never influences local unlock.

Related: [[Security Model]] · [[Cryptography]] · [[Testing]]
