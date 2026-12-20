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

---

## 11. As-built addendum: offline-first, cloud trust boundary, and test evidence

### Offline-first security statement

NEXLOCK's security guarantees for local protection do not depend on any
network service. Unlocking, password/PIN/Windows Hello verification, TOTP
verification (RFC 6238 HMAC-SHA1, 30 s, 6 digits, ±1 step, strict replay
counter), recovery codes, protection monitoring, lockouts, profiles/rules,
activity logging, and local notifications all execute locally with SQLite and
OS APIs. Email delivery and cloud sync are optional additions.

Fail-secure rules:

- If the cloud is unreachable, local authentication and protection continue.
  Sync failures are queued, never treated as an authentication or protection
  failure, and never weaken local policy.
- The cloud is never consulted to decide whether to lock or unlock.
- Pulled cloud events are stored in a local inbox for review and never
  auto-applied to security configuration.
- A conflict is flagged and kept; local configuration is not silently
  overwritten.
- Cloud sign-out keeps the local pending queue and disables sync.

### Cloud trust boundary

| Component | Sees Neon credentials? | Sees master password / PIN / TOTP secret / recovery codes? | Sees SMTP password? |
| --- | --- | --- | --- |
| Desktop exe (Tauri shell + core) | No | No plaintext beyond in-memory verification | Only via DPAPI/AES-GCM vault at send time |
| React frontend | No | No (secrets sent only as user input over IPC) | Write-only; never returned |
| Cloud backend (`cloud/`) | Yes, via runtime env `DATABASE_URL` | No | No |
| Neon PostgreSQL | No (not applicable) | No | No |

The database never stores plaintext local secrets. The cloud `users.password_hash`
is an Argon2id hash of the separate cloud account password. The TOTP secret
and recovery codes never leave the device; the cloud's `mfa_configuration`
and `recovery_codes` tables are schema-only reservations for future metadata
and hashes.

### Cloud token and transport details

- Tokens are HMAC-SHA256 signed with domain-separated keys derived from
  `CLOUD_TOKEN_SECRET`; access tokens are rejected as refresh tokens and vice
  versa. Default lifetimes 1 h / 30 days.
- Cloud access and refresh tokens are stored encrypted with AES-256-GCM in
  local SQLite (`cloud_access_token_enc`, `cloud_refresh_token_enc`).
- The backend redacts `channel_binding` from Neon URLs (unsupported by sqlx)
  and adds `sslmode=require` for non-local hosts. The URL is never logged.
- The desktop sync client uses `ureq` with rustls and explicit connect/total
  timeouts (5 s / 15 s).
- Sync client retries once after a 401 using the refresh token; if refresh
  also returns 401, stored tokens are cleared and the user is asked to sign in
  again. Local security is unaffected.

### Sync queue integrity

- Event ids are UUID v4 generated locally; `(user_id, event_id)` is unique on
  the server and an `event_id` is unique locally.
- `mark_synced` only accepts a server acknowledgement matching the exact event
  id; missing acks leave the row pending with backoff.
- Backoff: base 30 s doubling per attempt, capped at 1 h, plus jitter; non-forced
  syncs return early while backoff is active.

### Automated test evidence (offline/sync and security)

`cargo test -p nexlock-core` includes `tests/offline_sync.rs` with an
in-process `MockCloud` HTTP server. Covered scenarios include: queueing only
when enabled; UUID event ids; no discard on simulated outages; exponential
backoff and next-attempt time; marking synced only after explicit server
acknowledgement; conflict status retention; duplicate/idempotent acks; pull
inbox without auto-apply; sign-out retaining the pending queue; backfill on
sign-in; and that local protection/auth operations succeed while the cloud is
unreachable. `tests/security_flows.rs` covers the authentication matrix
(registration/email verification, MFA enrollment/disable/replace, recovery
flows with TOTP or recovery codes, email change, lockouts, reauth, etc.).

### Still honest about

- NEXLOCK remains a user-mode application lock, not a substitute for Windows
  account security, BitLocker, or administrator controls.
- Intruder webcam capture is not implemented in this build.
- Gmail/SMTP delivery depends on the user's app password; the desktop only
  stores it encrypted. The app password shared during development should be
  rotated by the user.
