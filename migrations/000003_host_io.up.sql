-- Host I/O metrics: iowait, per-disk and per-interface rates, and a richer
-- latest-sample summary for the overview. Additive only.

ALTER TABLE collections ADD COLUMN cpu_iowait_percent double precision;

ALTER TABLE server_statuses
    ADD COLUMN iowait_percent       double precision,
    ADD COLUMN load5                double precision,
    ADD COLUMN load15               double precision,
    ADD COLUMN mem_total_bytes      bigint,
    ADD COLUMN mem_avail_bytes      bigint,
    ADD COLUMN swap_total_bytes     bigint,
    ADD COLUMN swap_used_bytes      bigint,
    ADD COLUMN disk_max_mount       text NOT NULL DEFAULT '',
    ADD COLUMN disk_max_avail_bytes bigint,
    ADD COLUMN boot_time            timestamptz,
    ADD COLUMN last_duration_ms     bigint,
    ADD COLUMN prev_cpu_iowait      bigint,
    -- Previous disk/network counters (monitoring.IOBaseline) to compute rates.
    ADD COLUMN prev_io              jsonb;

-- Whole physical disks only (no partitions, dm, md or loop devices).
-- No FK to collections, like filesystem_samples: retention prunes by time.
CREATE TABLE disk_io_samples (
    id              bigserial PRIMARY KEY,
    collection_id   bigint           NOT NULL,
    server_id       bigint           NOT NULL REFERENCES servers (id),
    collected_at    timestamptz      NOT NULL,
    device          text             NOT NULL,
    read_rate       double precision, -- bytes/s; NULL = unavailable
    write_rate      double precision,
    read_ops_rate   double precision,
    write_ops_rate  double precision
);
CREATE INDEX idx_disk_io_samples_server_id_collected_at ON disk_io_samples (server_id, collected_at DESC);
CREATE INDEX idx_disk_io_samples_collected_at ON disk_io_samples (collected_at);

-- Loopback and container veth pairs are excluded.
CREATE TABLE net_samples (
    id            bigserial PRIMARY KEY,
    collection_id bigint           NOT NULL,
    server_id     bigint           NOT NULL REFERENCES servers (id),
    collected_at  timestamptz      NOT NULL,
    interface     text             NOT NULL,
    rx_rate       double precision, -- bytes/s; NULL = unavailable
    tx_rate       double precision,
    rx_errors     bigint,           -- count since the previous reading
    tx_errors     bigint,
    rx_drops      bigint,
    tx_drops      bigint
);
CREATE INDEX idx_net_samples_server_id_collected_at ON net_samples (server_id, collected_at DESC);
CREATE INDEX idx_net_samples_collected_at ON net_samples (collected_at);
