---
title: Cryptography
tags:
  - nexlock
  - security
---

# Cryptography

Part of [[00 Home]].

| Data | Storage |
| --- | --- |
| Master password | Argon2id v19 PHC string (m=19456 KiB, t=2, p=1, 16-byte salt) |
| PIN | Argon2id PHC string (`authentication_methods.secret_hash`) |
| TOTP secret | AES-256-GCM with DPAPI-wrapped DEK (stored in `mfa_configuration`) |
| SMTP password | AES-256-GCM with DPAPI-wrapped DEK (`settings.smtp_password_enc`) |
| Cloud access/refresh tokens | AES-256-GCM with DPAPI-wrapped DEK |
| Recovery codes | Salted SHA-256, single-use, 60 bits (`XXXX-XXXX-XXXX`, 32-char alphabet) |
| Email verification / reset codes (6 digits) | HMAC-SHA256 with DPAPI-wrapped pepper |
| Email verification / reset link tokens | SHA-256 of 32 random bytes |
| Session tokens | SHA-256 of 32 random bytes |
| Windows Hello | Nothing stored (WinRT handles verification) |
| Cloud account password | Argon2id hash in Neon (`users.password_hash`) |
| Cloud tokens | HMAC-SHA256 signed, domain-separated keys from `CLOUD_TOKEN_SECRET` |

## Key hierarchy

```mermaid
flowchart TD
    DPAPI[Windows DPAPI\nCurrentUser scope] -->|unprotects| KEYBIN[key.bin: magic NXLK1\n32-byte DEK + 32-byte pepper]
    KEYBIN --> DEK[DEK]
    KEYBIN --> PEP[Token pepper]
    DEK -->|AES-256-GCM\nnonce 12 || ciphertext || tag 16| S1[TOTP secret]
    DEK -->|AES-256-GCM| S2[SMTP password]
    DEK -->|AES-256-GCM| S3[Cloud tokens]
    PEP -->|HMAC-SHA256| S4[Email / reset codes 6 digits]
```

- Deleting `key.bin` makes encrypted secrets unrecoverable (TOTP and SMTP must
  be reconfigured).

## TOTP details

- RFC 6238, HMAC-SHA1, 30 s period, 6 digits, 20-byte random secret, base32.
- Verification window ±1 step.
- Replay protection: only counters strictly greater than
  `last_accepted_counter` are accepted; the counter updates in the same
  transaction.
- QR SVG generated in Rust (`totp::qr_svg`); secret never leaves the device,
  never uploaded.

## Randomness and comparison

- `OsRng` (BCryptGenRandom on Windows) only.
- Constant-time comparison (`subtle`) for hashes and tokens.

## No secrets in logs or events

- Event metadata is an allow-listed JSON object.
- Email templates never include passwords, TOTP codes, or recovery codes.
- Cloud backend logs never include the database URL, passwords, or tokens.

Related: [[Security Model]] · [[Secrets Handling]] · [[Local Database]]
