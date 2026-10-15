-- OIDC users, BFF sessions and login requests (see MANUAL, "Authentication").
-- Users are identified by the OIDC issuer and subject; name, e-mail and
-- username are presentation attributes refreshed at every login.
CREATE TABLE users (
    id               BIGSERIAL PRIMARY KEY,
    issuer           TEXT        NOT NULL,
    subject          TEXT        NOT NULL,
    name             TEXT        NOT NULL DEFAULT '',
    email            TEXT        NOT NULL DEFAULT '',
    username         TEXT        NOT NULL DEFAULT '',
    -- SSO roles from the last successful (re)validation; access derives from them.
    roles            JSONB       NOT NULL DEFAULT '[]',
    roles_checked_at TIMESTAMPTZ NOT NULL,
    last_login_at    TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_users_issuer_subject UNIQUE (issuer, subject)
);

-- The browser holds only an opaque random token; the table stores its
-- SHA-256, so a database leak doesn't yield usable session cookies. IdP
-- tokens are AES-GCM encrypted under the master key (never returned).
CREATE TABLE auth_sessions (
    id                   BIGSERIAL PRIMARY KEY,
    token_hash           BYTEA       NOT NULL,
    user_id              BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    tokens               BYTEA       NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL,
    last_seen_at         TIMESTAMPTZ NOT NULL,
    revalidated_at       TIMESTAMPTZ NOT NULL,
    revalidate_failed_at TIMESTAMPTZ,
    expires_at           TIMESTAMPTZ NOT NULL,
    user_agent           TEXT        NOT NULL DEFAULT '',
    CONSTRAINT uq_auth_sessions_token_hash UNIQUE (token_hash)
);
CREATE INDEX idx_auth_sessions_user_id ON auth_sessions (user_id);
CREATE INDEX idx_auth_sessions_expires_at ON auth_sessions (expires_at);

-- One pending Authorization Code request: single use (deleted on callback),
-- bound to the browser that started it, with the PKCE verifier encrypted and
-- only the hashes of the state, browser binding and nonce stored.
CREATE TABLE oidc_login_requests (
    state_hash   BYTEA       PRIMARY KEY,
    browser_hash BYTEA       NOT NULL,
    nonce_hash   BYTEA       NOT NULL,
    verifier     BYTEA       NOT NULL,
    return_to    TEXT        NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_oidc_login_requests_expires_at ON oidc_login_requests (expires_at);

-- Administrative changes now name who made them.
ALTER TABLE audit_events
    ADD COLUMN actor_user_id BIGINT,
    ADD COLUMN actor         TEXT NOT NULL DEFAULT '';
