-- Operational settings administered in the UI. Precedence, lowest first:
-- config.yml < settings_global < server_settings (host alert thresholds).
-- Values are sparse JSON objects {"<config key>": number}; durations in seconds.
CREATE TABLE settings_global (
    id         SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    overrides  JSONB       NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT        NOT NULL DEFAULT ''
);

CREATE TABLE server_settings (
    server_id  BIGINT      PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    overrides  JSONB       NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT        NOT NULL DEFAULT ''
);

-- Personal UI preferences (theme, views, layout, period, time zone), one
-- document per SSO user, so they follow the user across browsers.
CREATE TABLE user_preferences (
    user_id    BIGINT      PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    data       JSONB       NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL
);
