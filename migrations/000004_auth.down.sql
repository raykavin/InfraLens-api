ALTER TABLE audit_events
    DROP COLUMN IF EXISTS actor,
    DROP COLUMN IF EXISTS actor_user_id;
DROP TABLE IF EXISTS oidc_login_requests;
DROP TABLE IF EXISTS auth_sessions;
DROP TABLE IF EXISTS users;
