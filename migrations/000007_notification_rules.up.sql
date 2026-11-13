-- Notification rules and their asynchronous delivery (see MANUAL,
-- "Notification rules" and "Deliveries").

-- Transactional outbox: one row per alert transition, written in the same
-- transaction as the alert event (AlertRepository.AddEvent). The dispatcher
-- turns rows into deliveries and deletes them in one transaction, so an
-- event survives restarts and is dispatched once.
CREATE TABLE notification_outbox (
    id             BIGSERIAL   PRIMARY KEY,
    alert_event_id BIGINT      NOT NULL REFERENCES alert_events (id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_notification_outbox_alert_event_id UNIQUE (alert_event_id)
);

-- Rules administered under Notificações → Regras. kinds are the triggers
-- (alert kinds); an empty filter list matches everything.
CREATE TABLE notification_rules (
    id               BIGSERIAL   PRIMARY KEY,
    name             TEXT        NOT NULL,
    description      TEXT        NOT NULL DEFAULT '',
    enabled          BOOLEAN     NOT NULL DEFAULT TRUE,
    kinds            JSONB       NOT NULL DEFAULT '[]',
    min_severity     TEXT        NOT NULL CHECK (min_severity IN ('warning', 'critical')),
    on_open          BOOLEAN     NOT NULL,
    on_change        BOOLEAN     NOT NULL,
    on_recovery      BOOLEAN     NOT NULL,
    server_ids       JSONB       NOT NULL DEFAULT '[]',
    tags             JSONB       NOT NULL DEFAULT '[]',
    compose_projects JSONB       NOT NULL DEFAULT '[]',
    services         JSONB       NOT NULL DEFAULT '[]',
    containers       JSONB       NOT NULL DEFAULT '[]',
    cooldown_seconds INTEGER     NOT NULL CHECK (cooldown_seconds BETWEEN 0 AND 86400),
    -- 0: no reminders while the alert stays open.
    repeat_seconds   INTEGER     NOT NULL CHECK (repeat_seconds = 0 OR repeat_seconds BETWEEN 900 AND 604800),
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL,
    updated_by       TEXT        NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX uq_notification_rules_name ON notification_rules (lower(name));

-- N:N associations: the webhooks of a rule, and the users whose browsers
-- (every push subscription they enabled) receive it.
CREATE TABLE notification_rule_webhooks (
    rule_id    BIGINT NOT NULL REFERENCES notification_rules (id) ON DELETE CASCADE,
    webhook_id BIGINT NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, webhook_id)
);
CREATE INDEX idx_notification_rule_webhooks_webhook_id ON notification_rule_webhooks (webhook_id);

CREATE TABLE notification_rule_users (
    rule_id BIGINT NOT NULL REFERENCES notification_rules (id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, user_id)
);
CREATE INDEX idx_notification_rule_users_user_id ON notification_rule_users (user_id);

-- One delivery per destination (target: "webhook:<id>" or "push:<id>")
-- and event. delivery_key makes creating it idempotent; public_id is the
-- X-InfraLens-Delivery header, the same on every attempt. Alert, event,
-- rule and server ids are history without foreign keys: the record
-- outlives them until retention.deliveries.
CREATE TABLE notification_deliveries (
    id              BIGSERIAL   PRIMARY KEY,
    delivery_key    TEXT        NOT NULL,
    public_id       TEXT        NOT NULL,
    event_type      TEXT        NOT NULL,
    alert_id        BIGINT,
    alert_event_id  BIGINT,
    -- [{"id": 1, "name": "..."}]: every rule that sent this event here.
    rules           JSONB       NOT NULL DEFAULT '[]',
    server_id       BIGINT,
    server_name     TEXT        NOT NULL DEFAULT '',
    kind            TEXT        NOT NULL DEFAULT '',
    resource        TEXT        NOT NULL DEFAULT '',
    severity        TEXT        NOT NULL DEFAULT '',
    channel         TEXT        NOT NULL CHECK (channel IN ('webhook', 'push')),
    target          TEXT        NOT NULL,
    webhook_id      BIGINT      REFERENCES webhooks (id) ON DELETE SET NULL,
    subscription_id BIGINT      REFERENCES push_subscriptions (id) ON DELETE SET NULL,
    user_id         BIGINT      REFERENCES users (id) ON DELETE SET NULL,
    -- The destination's label when the delivery was created.
    destination     TEXT        NOT NULL,
    -- The JSON body of every attempt.
    payload         BYTEA       NOT NULL,
    status          TEXT        NOT NULL CHECK (status IN ('pending', 'processing', 'accepted', 'failed', 'exhausted', 'suppressed')),
    attempts        INTEGER     NOT NULL DEFAULT 0,
    max_attempts    INTEGER     NOT NULL,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    lease_until     TIMESTAMPTZ,
    last_status     INTEGER     NOT NULL DEFAULT 0,
    last_error      TEXT        NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL,
    completed_at    TIMESTAMPTZ,
    CONSTRAINT uq_notification_deliveries_delivery_key UNIQUE (delivery_key),
    CONSTRAINT uq_notification_deliveries_public_id UNIQUE (public_id)
);
CREATE INDEX idx_notification_deliveries_due ON notification_deliveries (next_attempt_at)
    WHERE status IN ('pending', 'processing');
CREATE INDEX idx_notification_deliveries_created_at ON notification_deliveries (created_at DESC);
CREATE INDEX idx_notification_deliveries_alert_id ON notification_deliveries (alert_id);
CREATE INDEX idx_notification_deliveries_target_created_at ON notification_deliveries (target, created_at);

-- Every attempt of a delivery; response is a bounded excerpt.
CREATE TABLE notification_attempts (
    id          BIGSERIAL   PRIMARY KEY,
    delivery_id BIGINT      NOT NULL REFERENCES notification_deliveries (id) ON DELETE CASCADE,
    number      INTEGER     NOT NULL,
    started_at  TIMESTAMPTZ NOT NULL,
    duration_ms INTEGER     NOT NULL,
    outcome     TEXT        NOT NULL,
    status      INTEGER     NOT NULL DEFAULT 0,
    error       TEXT        NOT NULL DEFAULT '',
    response    TEXT        NOT NULL DEFAULT ''
);
CREATE INDEX idx_notification_attempts_delivery_id ON notification_attempts (delivery_id);
