-- Back to Web Push: FCM tokens can't be used by it, so the devices go.
DELETE FROM push_subscriptions;
ALTER TABLE push_subscriptions RENAME CONSTRAINT uq_push_subscriptions_token_hash TO uq_push_subscriptions_endpoint_hash;
ALTER TABLE push_subscriptions ADD COLUMN endpoint_host TEXT NOT NULL DEFAULT '';
ALTER TABLE push_subscriptions RENAME COLUMN token TO subscription;
ALTER TABLE push_subscriptions RENAME COLUMN token_hash TO endpoint_hash;
CREATE TABLE push_vapid_key (
    id          SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    private_key BYTEA       NOT NULL,
    public_key  BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);
