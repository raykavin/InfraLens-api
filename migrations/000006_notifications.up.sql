-- Notification channels (see MANUAL, "Notifications"). Secrets, custom
-- headers, push subscriptions and the VAPID private key are AES-GCM
-- encrypted under the master key and never returned by the API.

-- HTTP destinations administered under Notificações → Webhooks. Deleting a
-- webhook removes its secret for good (no soft delete).
CREATE TABLE webhooks (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT        NOT NULL,
    description     TEXT        NOT NULL DEFAULT '',
    url             TEXT        NOT NULL,
    enabled         BOOLEAN     NOT NULL DEFAULT TRUE,
    secret          BYTEA       NOT NULL,
    -- JSON object {"Header-Name": "value"}.
    headers         BYTEA       NOT NULL,
    timeout_seconds INTEGER     NOT NULL CHECK (timeout_seconds BETWEEN 1 AND 60),
    max_attempts    INTEGER     NOT NULL CHECK (max_attempts BETWEEN 1 AND 20),
    created_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL,
    updated_by      TEXT        NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX uq_webhooks_name ON webhooks (lower(name));

-- One browser (or device) that accepted Web Push for a user. The endpoint
-- is a capability URL: only its SHA-256 (lookup, uniqueness) and its host
-- (display) are stored in clear. A browser belongs to the user who
-- subscribed with it last.
CREATE TABLE push_subscriptions (
    id              BIGSERIAL PRIMARY KEY,
    user_id         BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    endpoint_hash   BYTEA       NOT NULL,
    endpoint_host   TEXT        NOT NULL,
    -- JSON {endpoint, p256dh, auth}.
    subscription    BYTEA       NOT NULL,
    label           TEXT        NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL,
    last_success_at TIMESTAMPTZ,
    last_failure_at TIMESTAMPTZ,
    last_error      TEXT        NOT NULL DEFAULT '',
    CONSTRAINT uq_push_subscriptions_endpoint_hash UNIQUE (endpoint_hash)
);
CREATE INDEX idx_push_subscriptions_user_id ON push_subscriptions (user_id);

-- The application server key (VAPID, P-256) browsers subscribe with,
-- generated on first use. Replacing it invalidates every subscription.
CREATE TABLE push_vapid_key (
    id          SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    private_key BYTEA       NOT NULL,
    public_key  BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);
