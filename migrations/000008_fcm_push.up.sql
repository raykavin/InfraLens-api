-- Push moves from standard Web Push (VAPID) to Firebase Cloud Messaging.
-- A Web Push subscription can't receive through FCM: the browsers enable
-- push again (the account page asks), so the old rows go. The device is
-- now its FCM registration token, still encrypted with the master key and
-- known by its SHA-256. The VAPID key is no longer used.
DELETE FROM push_subscriptions;
ALTER TABLE push_subscriptions RENAME COLUMN endpoint_hash TO token_hash;
ALTER TABLE push_subscriptions RENAME COLUMN subscription TO token;
ALTER TABLE push_subscriptions DROP COLUMN endpoint_host;
ALTER TABLE push_subscriptions RENAME CONSTRAINT uq_push_subscriptions_endpoint_hash TO uq_push_subscriptions_token_hash;
DROP TABLE push_vapid_key;
