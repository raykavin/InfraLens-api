-- Docker container monitoring (observation only). Docker is reached over
-- the server's SSH connection; nothing is installed or exposed remotely.

ALTER TABLE servers ADD COLUMN docker_enabled boolean NOT NULL DEFAULT false;

-- Current Docker collection state per server, separate from the host
-- status so Docker failures never affect host availability.
CREATE TABLE docker_statuses (
    server_id            bigint PRIMARY KEY REFERENCES servers (id),
    state                text        NOT NULL DEFAULT 'pending',
    engine_version       text        NOT NULL DEFAULT '',
    api_version          text        NOT NULL DEFAULT '',
    host_cpus            integer,
    host_memory_bytes    bigint,
    last_collection_at   timestamptz,
    last_success_at      timestamptz,
    last_error_category  text        NOT NULL DEFAULT '',
    last_error_message   text        NOT NULL DEFAULT '',
    consecutive_failures integer     NOT NULL DEFAULT 0,
    duration_ms          bigint      NOT NULL DEFAULT 0,
    containers_total     integer     NOT NULL DEFAULT 0,
    containers_running   integer     NOT NULL DEFAULT 0,
    containers_unhealthy integer     NOT NULL DEFAULT 0,
    stats_missing        integer     NOT NULL DEFAULT 0,
    updated_at           timestamptz NOT NULL DEFAULT now()
);

-- One row per container instance (server + full Docker ID). Removed
-- containers stay with removed_at; a recreated instance links to the one
-- it replaced. Env values and arbitrary labels are never stored.
CREATE TABLE containers (
    id                  bigserial PRIMARY KEY,
    server_id           bigint      NOT NULL REFERENCES servers (id),
    container_id        text        NOT NULL,
    name                text        NOT NULL,
    -- compose:<project>/<service>/<number> or name:<name>; survives
    -- recreation and keys policies and alerts.
    identity_key        text        NOT NULL,
    image               text        NOT NULL DEFAULT '',
    image_tag           text        NOT NULL DEFAULT '',
    image_id            text        NOT NULL DEFAULT '',
    compose_project     text        NOT NULL DEFAULT '',
    compose_service     text        NOT NULL DEFAULT '',
    state               text        NOT NULL,
    health              text        NOT NULL DEFAULT 'none',
    created_at          timestamptz,
    started_at          timestamptz,
    finished_at         timestamptz,
    exit_code           integer,
    restart_count       integer     NOT NULL DEFAULT 0,
    restart_policy      text        NOT NULL DEFAULT '',
    ports               jsonb       NOT NULL DEFAULT '[]',
    networks            jsonb       NOT NULL DEFAULT '[]',
    mounts              jsonb       NOT NULL DEFAULT '[]',
    cpu_limit           double precision, -- explicit limit in CPUs; NULL = none
    memory_limit_bytes  bigint,           -- explicit limit; NULL = none
    replaces_id         bigint,
    first_seen_at       timestamptz NOT NULL,
    last_seen_at        timestamptz NOT NULL,
    removed_at          timestamptz,
    -- Latest metrics (NULL when not running or not measured).
    last_sample_at      timestamptz,
    cpu_percent         double precision,
    cpu_capacity        double precision,
    mem_used_bytes      bigint,
    mem_limit_bytes     bigint,
    mem_percent         double precision,
    net_rx_rate         double precision,
    net_tx_rate         double precision,
    blk_read_rate       double precision,
    blk_write_rate      double precision,
    pids                bigint,
    -- Raw counters of the latest stats read, the baseline for rates.
    stats_read_at       timestamptz,
    stats_started_at    timestamptz,
    cpu_total_ns        bigint,
    net_rx_bytes        bigint,
    net_tx_bytes        bigint,
    blk_read_bytes      bigint,
    blk_write_bytes     bigint,
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_containers_server_id_container_id ON containers (server_id, container_id);
CREATE INDEX idx_containers_server_id_identity_key ON containers (server_id, identity_key);
CREATE INDEX idx_containers_removed_at ON containers (removed_at);

-- Metrics of running containers, one row per container and collection.
CREATE TABLE container_samples (
    id             bigserial PRIMARY KEY,
    -- No FK: retention prunes samples by time in batches (see
    -- filesystem_samples).
    container_id   bigint           NOT NULL,
    server_id      bigint           NOT NULL,
    collected_at   timestamptz      NOT NULL,
    cpu_percent    double precision,
    mem_used_bytes bigint,
    mem_percent    double precision,
    net_rx_rate    double precision,
    net_tx_rate    double precision,
    blk_read_rate  double precision,
    blk_write_rate double precision,
    pids           bigint
);
CREATE INDEX idx_container_samples_container_id_collected_at ON container_samples (container_id, collected_at);
CREATE INDEX idx_container_samples_collected_at ON container_samples (collected_at);

-- Lifecycle events. source = 'docker' when the time comes from Docker's
-- own timestamps, 'poll' when the change was only noticed between two
-- collections (it happened somewhere in (not_before, occurred_at]).
CREATE TABLE container_events (
    id             bigserial PRIMARY KEY,
    container_id   bigint      NOT NULL, -- no FK, pruned by time
    server_id      bigint      NOT NULL,
    identity_key   text        NOT NULL,
    container_name text        NOT NULL,
    kind           text        NOT NULL,
    source         text        NOT NULL,
    occurred_at    timestamptz NOT NULL,
    not_before     timestamptz,
    from_value     text        NOT NULL DEFAULT '',
    to_value       text        NOT NULL DEFAULT '',
    count          integer     NOT NULL DEFAULT 0
);
CREATE INDEX idx_container_events_container_id_occurred_at ON container_events (container_id, occurred_at);
CREATE INDEX idx_container_events_server_id_kind_occurred_at ON container_events (server_id, kind, occurred_at);
CREATE INDEX idx_container_events_occurred_at ON container_events (occurred_at);

-- Operator preferences per identity, so they survive recreation.
CREATE TABLE container_policies (
    id             bigserial PRIMARY KEY,
    server_id      bigint      NOT NULL REFERENCES servers (id),
    identity_key   text        NOT NULL,
    expect_running boolean     NOT NULL DEFAULT false,
    ignore_alerts  boolean     NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_container_policies_server_id_identity_key ON container_policies (server_id, identity_key);
