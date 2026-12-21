-- Local accounts replace the SSO: users sign in with a username and a
-- password (an argon2id hash), and each account has a built-in profile.

-- Sessions held the provider's tokens: everyone signs in again.
DELETE FROM auth_sessions;
ALTER TABLE auth_sessions
    DROP COLUMN tokens,
    DROP COLUMN revalidated_at,
    DROP COLUMN revalidate_failed_at;
DROP TABLE oidc_login_requests;

ALTER TABLE users
    ADD COLUMN profile             TEXT        NOT NULL DEFAULT 'viewer',
    ADD COLUMN password_hash       TEXT        NOT NULL DEFAULT '',
    ADD COLUMN password_changed_at TIMESTAMPTZ,
    ADD COLUMN disabled_at         TIMESTAMPTZ,
    ADD COLUMN failed_logins       INTEGER     NOT NULL DEFAULT 0,
    ADD COLUMN locked_until        TIMESTAMPTZ;

-- The built-in administrator of the SSO-less mode stays the administrator:
-- its preferences, push devices and notification rules keep pointing at it,
-- and the first access gives it a username and a password.
UPDATE users SET profile = 'admin' WHERE roles ? 'infra-lens:default-admin';
-- Users who came from an SSO keep their history, disabled and without a
-- password until an administrator gives them a profile and a password.
UPDATE users SET disabled_at = now() WHERE NOT roles ? 'infra-lens:default-admin';

-- Usernames are unique and lowercase; empty, malformed or repeated ones
-- get one from the id.
UPDATE users SET username = lower(btrim(username));
UPDATE users u SET username = 'usuario' || u.id
 WHERE u.username !~ '^[a-z0-9][a-z0-9._-]{1,63}$'
    OR EXISTS (SELECT 1 FROM users o WHERE o.username = u.username AND o.id < u.id);

ALTER TABLE users
    DROP CONSTRAINT uq_users_issuer_subject,
    DROP COLUMN issuer,
    DROP COLUMN subject,
    DROP COLUMN roles,
    DROP COLUMN roles_checked_at,
    ALTER COLUMN last_login_at DROP NOT NULL,
    ADD CONSTRAINT ck_users_profile CHECK (profile IN ('viewer', 'operator', 'admin'));
CREATE UNIQUE INDEX uq_users_username ON users (username);
