-- Back to the SSO schema. Passwords are lost: the lowest-id administrator
-- becomes the built-in administrator of the SSO-less mode again; the other
-- accounts keep their rows (history, rules) under a local subject.
DROP INDEX uq_users_username;
ALTER TABLE users
    DROP CONSTRAINT ck_users_profile,
    ADD COLUMN issuer           TEXT        NOT NULL DEFAULT 'infra-lens:local',
    ADD COLUMN subject          TEXT        NOT NULL DEFAULT '',
    ADD COLUMN roles            JSONB       NOT NULL DEFAULT '[]',
    ADD COLUMN roles_checked_at TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE users SET subject = 'local-' || id;
UPDATE users SET subject = 'admin', roles = '["infra-lens:default-admin"]'
 WHERE id = (SELECT min(id) FROM users WHERE profile = 'admin');
UPDATE users SET last_login_at = created_at WHERE last_login_at IS NULL;
ALTER TABLE users
    ALTER COLUMN issuer DROP DEFAULT,
    ALTER COLUMN subject DROP DEFAULT,
    ALTER COLUMN roles_checked_at DROP DEFAULT,
    ALTER COLUMN last_login_at SET NOT NULL,
    DROP COLUMN profile,
    DROP COLUMN password_hash,
    DROP COLUMN password_changed_at,
    DROP COLUMN disabled_at,
    DROP COLUMN failed_logins,
    DROP COLUMN locked_until,
    ADD CONSTRAINT uq_users_issuer_subject UNIQUE (issuer, subject);

DELETE FROM auth_sessions;
ALTER TABLE auth_sessions
    ADD COLUMN tokens               BYTEA       NOT NULL DEFAULT '\x',
    ADD COLUMN revalidated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN revalidate_failed_at TIMESTAMPTZ;
ALTER TABLE auth_sessions
    ALTER COLUMN tokens DROP DEFAULT,
    ALTER COLUMN revalidated_at DROP DEFAULT;

CREATE TABLE oidc_login_requests (
    state_hash   BYTEA       PRIMARY KEY,
    browser_hash BYTEA       NOT NULL,
    nonce_hash   BYTEA       NOT NULL,
    verifier     BYTEA       NOT NULL,
    return_to    TEXT        NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_oidc_login_requests_expires_at ON oidc_login_requests (expires_at);
