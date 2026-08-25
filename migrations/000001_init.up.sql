-- Initial schema. All timestamps are timestamptz and written in UTC.

CREATE TABLE credentials (
    id                    bigserial PRIMARY KEY,
    name                  text        NOT NULL,
    description           text        NOT NULL DEFAULT '',
    algorithm             text        NOT NULL,
    public_key            text        NOT NULL,
    fingerprint           text        NOT NULL,
    origin                text        NOT NULL,
    status                text        NOT NULL DEFAULT 'active',
    -- OpenSSH private key encrypted with the master key (AES-256-GCM).
    encrypted_private_key bytea       NOT NULL,
    rotated_from_id       bigint      REFERENCES credentials (id),
    disabled_at           timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    deleted_at            timestamptz
);
CREATE UNIQUE INDEX uq_credentials_name ON credentials (lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX idx_credentials_deleted_at ON credentials (deleted_at);

CREATE TABLE servers (
    id                           bigserial PRIMARY KEY,
    name                         text        NOT NULL,
    description                  text        NOT NULL DEFAULT '',
    host                         text        NOT NULL,
    port                         integer     NOT NULL DEFAULT 4412 CHECK (port BETWEEN 1 AND 65535),
    username                     text        NOT NULL,
    credential_id                bigint      REFERENCES credentials (id),
    tags                         jsonb       NOT NULL DEFAULT '[]',
    monitoring_enabled           boolean     NOT NULL DEFAULT true,
    archived_at                  timestamptz,
    host_key                     text        NOT NULL DEFAULT '',
    host_key_fingerprint         text        NOT NULL DEFAULT '',
    host_key_status              text        NOT NULL DEFAULT 'unknown',
    pending_host_key             text        NOT NULL DEFAULT '',
    pending_host_key_fingerprint text        NOT NULL DEFAULT '',
    host_key_verified_at         timestamptz,
    created_at                   timestamptz NOT NULL DEFAULT now(),
    updated_at                   timestamptz NOT NULL DEFAULT now(),
    deleted_at                   timestamptz
);
CREATE UNIQUE INDEX uq_servers_name ON servers (lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX idx_servers_credential_id ON servers (credential_id);
CREATE INDEX idx_servers_tags ON servers USING gin (tags);
CREATE INDEX idx_servers_deleted_at ON servers (deleted_at);

-- Current state per server. Streak counters and the open incident live
-- here so a backend restart resumes them instead of duplicating incidents.
CREATE TABLE server_statuses (
    server_id             bigint PRIMARY KEY REFERENCES servers (id),
    state                 text        NOT NULL DEFAULT 'pending',
    consecutive_failures  integer     NOT NULL DEFAULT 0,
    consecutive_successes integer     NOT NULL DEFAULT 0,
    consecutive_partials  integer     NOT NULL DEFAULT 0,
    first_failure_at      timestamptz,
    last_success_at       timestamptz,
    last_failure_at       timestamptz,
    last_collection_at    timestamptz,
    last_result           text        NOT NULL DEFAULT '',
    last_error_category   text        NOT NULL DEFAULT '',
    last_error_message    text        NOT NULL DEFAULT '',
    -- No FK: avoids a cycle with incidents; kept consistent by the recorder.
    open_incident_id      bigint,
    last_sample_at        timestamptz,
    cpu_percent           double precision,
    memory_percent        double precision,
    swap_percent          double precision,
    disk_max_percent      double precision,
    load1                 double precision,
    cpu_count             integer,
    hostname              text        NOT NULL DEFAULT '',
    os_name               text        NOT NULL DEFAULT '',
    kernel_version        text        NOT NULL DEFAULT '',
    architecture          text        NOT NULL DEFAULT '',
    uptime_seconds        bigint,
    prev_cpu_total        bigint,
    prev_cpu_idle         bigint,
    prev_boot_time        bigint,
    updated_at            timestamptz NOT NULL DEFAULT now()
);

-- Time series: one row per collection attempt. NULL metrics = unavailable.
CREATE TABLE collections (
    id               bigserial PRIMARY KEY,
    server_id        bigint           NOT NULL REFERENCES servers (id),
    started_at       timestamptz      NOT NULL,
    finished_at      timestamptz      NOT NULL,
    duration_ms      bigint           NOT NULL,
    result           text             NOT NULL,
    error_category   text             NOT NULL DEFAULT '',
    error_message    text             NOT NULL DEFAULT '',
    missing          jsonb            NOT NULL DEFAULT '[]',
    cpu_percent      double precision,
    cpu_count        integer,
    load1            double precision,
    load5            double precision,
    load15           double precision,
    mem_total_bytes  bigint,
    mem_used_bytes   bigint,
    mem_avail_bytes  bigint,
    mem_percent      double precision,
    swap_total_bytes bigint,
    swap_used_bytes  bigint,
    swap_percent     double precision,
    uptime_seconds   bigint
);
CREATE INDEX idx_collections_server_id_started_at ON collections (server_id, started_at DESC);
CREATE INDEX idx_collections_started_at ON collections (started_at);

CREATE TABLE filesystem_samples (
    id             bigserial PRIMARY KEY,
    -- No FK to collections: retention prunes both tables by time in
    -- batches, and a cascading FK would make each batch much slower.
    collection_id  bigint           NOT NULL,
    server_id      bigint           NOT NULL REFERENCES servers (id),
    collected_at   timestamptz      NOT NULL,
    device         text             NOT NULL,
    mount_point    text             NOT NULL,
    fs_type        text             NOT NULL,
    size_bytes     bigint           NOT NULL,
    used_bytes     bigint           NOT NULL,
    avail_bytes    bigint           NOT NULL,
    used_percent   double precision NOT NULL,
    inodes_total   bigint,
    inodes_used    bigint,
    inodes_free    bigint,
    inodes_percent double precision
);
CREATE INDEX idx_filesystem_samples_server_id_collected_at ON filesystem_samples (server_id, collected_at DESC);
CREATE INDEX idx_filesystem_samples_collection_id ON filesystem_samples (collection_id);
CREATE INDEX idx_filesystem_samples_collected_at ON filesystem_samples (collected_at);

CREATE TABLE incidents (
    id               bigserial PRIMARY KEY,
    server_id        bigint      NOT NULL REFERENCES servers (id),
    status           text        NOT NULL,
    cause            text        NOT NULL,
    last_success_at  timestamptz,
    first_failure_at timestamptz NOT NULL,
    confirmed_at     timestamptz NOT NULL,
    ended_at         timestamptz,
    resolution       text        NOT NULL DEFAULT '',
    failure_count    integer     NOT NULL DEFAULT 0,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
-- At most one open incident per server, even across restarts.
CREATE UNIQUE INDEX uq_incidents_server_id_open ON incidents (server_id) WHERE status = 'open';
CREATE INDEX idx_incidents_server_id_first_failure_at ON incidents (server_id, first_failure_at DESC);
CREATE INDEX idx_incidents_status_ended_at ON incidents (status, ended_at);

CREATE TABLE alerts (
    id           bigserial PRIMARY KEY,
    server_id    bigint           NOT NULL REFERENCES servers (id),
    kind         text             NOT NULL,
    resource     text             NOT NULL DEFAULT '',
    severity     text             NOT NULL,
    status       text             NOT NULL,
    value        double precision NOT NULL,
    threshold    double precision NOT NULL,
    message      text             NOT NULL DEFAULT '',
    opened_at    timestamptz      NOT NULL,
    last_seen_at timestamptz      NOT NULL,
    resolved_at  timestamptz,
    resolution   text             NOT NULL DEFAULT '',
    created_at   timestamptz      NOT NULL DEFAULT now(),
    updated_at   timestamptz      NOT NULL DEFAULT now()
);
-- At most one open alert per condition.
CREATE UNIQUE INDEX uq_alerts_server_id_kind_resource_open ON alerts (server_id, kind, resource) WHERE status = 'open';
CREATE INDEX idx_alerts_status_severity ON alerts (status, severity);
CREATE INDEX idx_alerts_server_id_opened_at ON alerts (server_id, opened_at DESC);
CREATE INDEX idx_alerts_status_resolved_at ON alerts (status, resolved_at);

CREATE TABLE alert_events (
    id          bigserial PRIMARY KEY,
    alert_id    bigint           NOT NULL REFERENCES alerts (id),
    event       text             NOT NULL,
    severity    text             NOT NULL,
    value       double precision NOT NULL,
    threshold   double precision NOT NULL,
    occurred_at timestamptz      NOT NULL
);
CREATE INDEX idx_alert_events_alert_id ON alert_events (alert_id);

CREATE TABLE audit_events (
    id           bigserial PRIMARY KEY,
    occurred_at  timestamptz NOT NULL,
    operation    text        NOT NULL,
    target_type  text        NOT NULL,
    -- No FK: the audit trail outlives the records it mentions.
    target_id    bigint,
    target_label text        NOT NULL DEFAULT '',
    result       text        NOT NULL,
    detail       text        NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_events_occurred_at ON audit_events (occurred_at DESC);

CREATE TABLE key_installations (
    id            bigserial PRIMARY KEY,
    server_id     bigint      NOT NULL REFERENCES servers (id),
    credential_id bigint      NOT NULL REFERENCES credentials (id),
    remote_user   text        NOT NULL,
    status        text        NOT NULL,
    last_error    text        NOT NULL DEFAULT '',
    installed_at  timestamptz,
    verified_at   timestamptz,
    removed_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_key_installations_server_id_credential_id_remote_user
    ON key_installations (server_id, credential_id, remote_user);
CREATE INDEX idx_key_installations_credential_id ON key_installations (credential_id);
