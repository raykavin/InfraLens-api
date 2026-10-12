DROP TABLE IF EXISTS net_samples;
DROP TABLE IF EXISTS disk_io_samples;
ALTER TABLE server_statuses
    DROP COLUMN IF EXISTS prev_io,
    DROP COLUMN IF EXISTS prev_cpu_iowait,
    DROP COLUMN IF EXISTS last_duration_ms,
    DROP COLUMN IF EXISTS boot_time,
    DROP COLUMN IF EXISTS disk_max_avail_bytes,
    DROP COLUMN IF EXISTS disk_max_mount,
    DROP COLUMN IF EXISTS swap_used_bytes,
    DROP COLUMN IF EXISTS swap_total_bytes,
    DROP COLUMN IF EXISTS mem_avail_bytes,
    DROP COLUMN IF EXISTS mem_total_bytes,
    DROP COLUMN IF EXISTS load15,
    DROP COLUMN IF EXISTS load5,
    DROP COLUMN IF EXISTS iowait_percent;
ALTER TABLE collections DROP COLUMN IF EXISTS cpu_iowait_percent;
