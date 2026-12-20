-- NEXLOCK cloud schema (Neon PostgreSQL).
--
-- SECURITY: this database never stores plaintext master passwords, PINs,
-- Google Authenticator TOTP secrets, or recovery codes. The desktop app is
-- local-first: secrets stay encrypted on the user's computer. The cloud only
-- receives an Argon2id hash of the separate *cloud* account password and the
-- non-secret event stream produced by the sync queue.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_uidx ON users (lower(email));

-- ---------------------------------------------------------------------------
-- email_verification_tokens (hashed tokens only)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  BYTEA NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS email_verification_tokens_user_idx
    ON email_verification_tokens (user_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- mfa_configuration (metadata only; TOTP secrets never reach the cloud)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mfa_configuration (
    user_id          UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    enrolled_at      TIMESTAMPTZ,
    last_verified_at TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- recovery_codes (salted hashes only; plaintext codes never reach the cloud)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS recovery_codes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS recovery_codes_user_idx ON recovery_codes (user_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- password_reset_tokens (hashed tokens only)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  BYTEA NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS password_reset_tokens_user_idx
    ON password_reset_tokens (user_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- security_events (informational audit trail of synced non-secret events)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_events (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_id          UUID NOT NULL,
    entity_type       TEXT NOT NULL,
    entity_id         TEXT NOT NULL,
    operation         TEXT NOT NULL,
    payload           JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_updated_at TIMESTAMPTZ NOT NULL,
    server_sequence   BIGSERIAL,
    server_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    device_id         TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, event_id)
);
CREATE INDEX IF NOT EXISTS security_events_user_seq_idx ON security_events (user_id, server_sequence);

-- ---------------------------------------------------------------------------
-- account_settings (latest non-secret settings snapshot per user/device)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS account_settings (
    user_id           UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    settings          JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- sync_events: idempotent per-user event log with a monotonic server sequence.
-- The desktop queue is only marked "synced" after this table confirms an event.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sync_events (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_id          UUID NOT NULL,
    device_id         TEXT NOT NULL DEFAULT '',
    entity_type       TEXT NOT NULL,
    entity_id         TEXT NOT NULL,
    operation         TEXT NOT NULL,
    payload           JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_updated_at TIMESTAMPTZ NOT NULL,
    server_sequence   BIGSERIAL,
    server_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    conflict          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, event_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS sync_events_server_sequence_uidx ON sync_events (server_sequence);
CREATE INDEX IF NOT EXISTS sync_events_pull_idx ON sync_events (user_id, server_sequence);
CREATE INDEX IF NOT EXISTS sync_events_entity_idx
    ON sync_events (user_id, entity_type, entity_id, client_updated_at DESC);
