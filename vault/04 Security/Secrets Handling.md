---
title: Secrets Handling
tags:
  - nexlock
  - security
  - reference
---

# Secrets Handling

Part of [[00 Home]].

> [!danger] Never commit secrets
> No real credentials, connection strings, token secrets, or SMTP passwords are
> stored in this repository - not in source, frontend, docs, this vault, or
> `.env` files under version control. `.gitignore` excludes `.env*` (except
> `.env.example`), `*.db*`, `key.bin`, `*.log`.

## Where each secret lives

| Secret | Where it lives | Who can read it |
| --- | --- | --- |
| Master password | Argon2id hash in local SQLite | Only verifier |
| PIN | Argon2id hash in local SQLite | Only verifier |
| TOTP secret | AES-256-GCM ciphertext in local SQLite | Desktop core (via DPAPI key) |
| Recovery codes | Salted SHA-256 hashes in local SQLite | Only verifier |
| SMTP password | AES-256-GCM ciphertext in local SQLite (`settings.smtp_password_enc`) or `NEXLOCK_SMTP_*` env fallback | Desktop core; write-only in UI |
| Cloud access/refresh tokens | AES-256-GCM ciphertext in local SQLite | Desktop sync client |
| Cloud account password | Argon2id hash in Neon `users.password_hash` | Cloud backend verifier |
| `DATABASE_URL` | Runtime environment of `nexlock-cloud` only | Cloud backend process |
| `CLOUD_TOKEN_SECRET` | Runtime environment of `nexlock-cloud` only | Cloud backend process |
| UI session token | Memory of `NEXLOCK.exe` only | Desktop shell |

## Environment variables (runtime only)

- Desktop: `NEXLOCK_DATA_DIR`, `NEXLOCK_AGENT_EXE`, `NEXLOCK_CLOUD_URL`,
  `NEXLOCK_SMTP_*` (optional fallbacks).
- Cloud backend: `DATABASE_URL`, `CLOUD_TOKEN_SECRET`, `CLOUD_BIND_ADDR`,
  `CLOUD_ACCESS_TTL_SECONDS`, `CLOUD_REFRESH_TTL_SECONDS`, `RUST_LOG`.

Templates without values: `cloud/.env.example`, `README.md`.

## SMTP seeding helper

`crates/nexlock-core/examples/nexlock_setup.rs` stores SMTP settings encrypted
in the local vault from environment variables without printing the password:

```powershell
cargo run -p nexlock-core --example nexlock_setup -- seed-smtp
cargo run -p nexlock-core --example nexlock_setup -- smtp-status
cargo run -p nexlock-core --example nexlock_setup -- test-email
```

## Guidance

- Use a provider app password for SMTP (Gmail requires the From address to
  match the authenticated account). Rotate it if it was ever shared in plain
  text.
- Treat the Neon connection string as sensitive; pass it only via environment
  variables at runtime and rotate credentials if exposed.
- In hosting, use the platform secret manager for `DATABASE_URL` and
  `CLOUD_TOKEN_SECRET`.

Related: [[Cryptography]] · [[Cloud Backend]] · [[Getting Started]]
