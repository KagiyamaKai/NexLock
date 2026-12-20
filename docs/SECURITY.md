# NEXLOCK - Security Model & Limitations

## 1. Protected assets

- Master password and PIN (never stored in plaintext).
- TOTP secret (encrypted at rest, DPAPI-wrapped key).
- SMTP app password (encrypted at rest, DPAPI-wrapped key).
- Recovery codes (hashed, single-use).
- Email verification / password reset codes and tokens (hashed, expiring,
  single-use).
- Protection configuration (locked applications and rules).

## 2. Trust boundaries

```
React frontend (untrusted input)
        |  Tauri invoke (IPC, capability-restricted)
        v
NEXLOCK.exe Rust backend (commands -> services -> core)  <--- auth/session checks
        |  named pipe \\.\pipe\nexlock-agent-v1
        v
nexlock-agent.exe (verifies unlock credentials itself, monitors processes)
        |
        v
SQLite (%LOCALAPPDATA%\NEXLOCK) + DPAPI-protected key file
```

- All validation and authorization happen in Rust. The frontend only displays
  state and collects input.
- The agent never trusts an "unlocked" message from the UI without verifying
  the credential against the stored hash and rate limits.

## 3. Authentication rules

| Operation | Required verification |
| --------- | --------------------- |
| Registration | Email format + unique + strong password; email must be verified before protection is enabled |
| Initial MFA enrollment | Verified email + password reauth + valid TOTP confirmation |
| Normal app unlock | Configured primary auth: password, PIN, or Windows Hello (TOTP optional via setting) |
| Open settings / unlock NEXLOCK | Primary auth |
| Password reset | Verified email code + TOTP (or single-use recovery code) + new password; revokes sessions |
| Change registered email | Primary auth + TOTP + verification of the new email |
| Disable Google MFA | Primary auth + current TOTP |
| Replace authenticator | Primary auth + current TOTP + new secret confirmation |
| Regenerate recovery codes | Primary auth + TOTP |
| Pause protection / change security settings | Primary auth + TOTP if MFA enabled |
| Change password / PIN | Primary auth (+ TOTP if MFA enabled) |
| Use recovery code | Email code + recovery code (single-use); MFA stays enabled; notification sent |

Email verification never enables MFA. MFA never verifies an email address.
Normal unlocks never ask for an email code.

## 4. Cryptographic choices

- **Argon2id** v19, m=19456 KiB, t=2, p=1, 16-byte random salt, PHC string
  format (`argon2` crate). Used for master password and PIN.
- **Key hierarchy**: random 32-byte DEK generated on first run; wrapped with
  Windows DPAPI (`CryptProtectData`, `CRYPTPROTECT_LOCAL_MACHINE` not used,
  scope = current user, `CRYPTPROTECT_UI_FORBIDDEN`) and stored in
  `%LOCALAPPDATA%\NEXLOCK\key.bin` together with a random 32-byte token pepper.
  DEK never touches disk unwrapped.
- **AES-256-GCM** (`aes-gcm` crate, OsRng 96-bit nonce) for TOTP secret and SMTP
  password. Format: `nonce(12) || ciphertext || tag(16)`.
- **TOTP**: RFC 6238, HMAC-SHA1, 30 s period, 6 digits, secret 20 random bytes,
  base32 (no padding). Verification window ±1 step. Replay protection: only
  counters strictly greater than `mfa_configuration.last_accepted_counter` are
  accepted; the counter is updated in the same transaction as acceptance.
- **Recovery codes**: 10 codes, 12 chars from a 32-char unambiguous alphabet
  (60 bits), formatted `XXXX-XXXX-XXXX`; stored as salted SHA-256; consumed
  atomically with `UPDATE ... WHERE used_at IS NULL` and checked by row count.
- **Email / reset codes**: 6-digit CSPRNG (rejection sampling, no modulo bias),
  stored as HMAC-SHA256 with DPAPI-protected pepper. Link tokens: 32 random
  bytes, stored as SHA-256. Expiry: email verification 10 min, password reset
  15 min (configurable in recovery settings). Max 5 attempts per token.
  Resend cooldown 60 s.
- **Sessions**: 32 random bytes, SHA-256 stored, expiry + revocation.
- **Constant-time comparison** for all hashes and tokens (`subtle`).
- **Randomness**: `OsRng` (BCryptGenRandom on Windows) only.
- **No secrets in logs or security events**: event metadata is an allow-listed
  JSON object; templates never include passwords, TOTP codes, or recovery
  codes.

## 5. Rate limiting & lockout

| Action | Limit |
| ------ | ----- |
| Primary auth (password / PIN / Hello / TOTP) | Failed-attempt limit (default 5) -> lockout (default 5 min), configurable |
| TOTP verification | 5 failures / 5 min; replay rejected |
| Email code verification | 5 attempts per token, then token invalidated |
| Resend verification / reset email | 60 s cooldown |
| Recovery | Cooldown between recovery attempts; session revocation on success |

Lockouts are persisted in `authentication_attempts`, so restarting the app does
not reset them.

## 6. Application protection: what is real and what is not

**Implemented (Phase 9):**
- `nexlock-agent.exe` monitors process creation via Toolhelp32 snapshots every
  ~100 ms, pre-filtered by executable name, verified by full canonical path.
- Matches enabled apps in the active profile; terminates the process before it
  can show a window; asks for primary auth in the lock-prompt window; relaunches
  the executable on success.
- Unlock tracking per executable path (multi-process apps), inactivity and
  timeout relocking, startup rule, schedules, Lock All, Pause/Resume.
- Agent runs without administrator rights; autostarts at sign-in.

**Explicitly NOT claimed:**
- Protection against local administrators, malware running as the user or
  SYSTEM, Safe Mode / offline modification, or anyone who kills the agent.
- Blocking elevated processes unless the optional elevated agent is installed
  (one-time admin action, still not tamper-proof).
- Windows AppLocker is unavailable on Windows 11 Pro. WDAC / App Control for
  Business is an administrator-deployed allow/deny policy without per-launch
  password prompts; it is documented here and not used.
- UWP / Store apps without a normal executable path are not covered.
- Relaunched apps do not receive the original command-line arguments.
- A locked app may briefly appear before termination (~100 ms polling).
- NEXLOCK never terminates processes that do not match a configured protected
  executable path, and never interferes with Windows security software.

**Optional elevated mode:** a Task Scheduler entry with highest privileges
(requires UAC once) lets the agent also stop elevated protected apps. The UI
labels it as an optional extension and explains the requirement.

## 7. Recovery & emergency procedures

1. **Forgot password, authenticator available**: email -> email code -> TOTP
   code -> new password -> sessions revoked -> notification email.
2. **Authenticator lost, recovery codes available**: email -> email code ->
   single-use recovery code -> new password; MFA remains enabled; user should
   replace the authenticator afterwards (email + recovery code if needed);
   notification email sent; cooldown applies.
3. **Both authenticator and recovery codes lost**: there is no unauthenticated
   bypass. Because NEXLOCK is local-first, the OS account owner can reset the
   NEXLOCK data directory (`%LOCALAPPDATA%\NEXLOCK`), which removes the account
   and protection configuration. This is documented in the app, and it is
   another reason NEXLOCK does not claim protection against local
   administrators.

## 8. Email security

- TLS via rustls (implicit TLS 465 or STARTTLS 587); no plaintext SMTP.
- SMTP credentials stored encrypted with the DEK (DPAPI-wrapped), never
  returned to the frontend, never logged; can be seeded from environment
  variables.
- Sender address must match the SMTP account (Gmail requirement).
- Verification and notification emails contain no passwords, TOTP codes, or
  recovery codes.

## 9. Privacy (intruder detection / webcam)

- Optional, off by default, explicit consent dialog before enabling.
- Captures are stored locally under `%LOCALAPPDATA%\NEXLOCK\intruder\`, never
  uploaded, with a visible retention limit (default 20 captures) and a "Delete
  all captures" button.
- Only triggered after the configured number of consecutive failed
  authentications.
- Notification emails for suspicious activity contain no images.

## 10. Data location & backup

- `%LOCALAPPDATA%\NEXLOCK\nexlock.db` (+ `-wal`, `-shm`), `key.bin`, `icons\`,
  `intruder\`.
- Deleting `key.bin` makes encrypted secrets unrecoverable (TOTP/SMTP must be
  reconfigured).
- Export of security logs excludes all secrets by construction.
