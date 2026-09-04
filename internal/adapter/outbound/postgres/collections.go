package postgres

import (
	"context"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// CollectionRepository implements port.CollectionRepository.
type CollectionRepository struct{ *DB }

var _ port.CollectionRepository = CollectionRepository{}

// Insert stores a collection and its filesystem samples.
func (r CollectionRepository) Insert(ctx context.Context, c *entity.Collection) error {
	return mapErr(r.conn(ctx).Create(c).Error)
}

func (r CollectionRepository) Recent(ctx context.Context, serverID uint, limit int) ([]entity.Collection, error) {
	var out []entity.Collection
	err := r.conn(ctx).Where("server_id = ?", serverID).Order("started_at DESC").Limit(limit).Find(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) LatestFilesystems(ctx context.Context, serverID uint) ([]entity.FilesystemSample, error) {
	var out []entity.FilesystemSample
	err := r.conn(ctx).Where(`collection_id = (SELECT collection_id FROM filesystem_samples
		WHERE server_id = ? ORDER BY collected_at DESC LIMIT 1)`, serverID).
		Order("mount_point").Find(&out).Error
	return out, mapErr(err)
}

// History aggregates collections into fixed buckets aligned on from.
// Buckets without any attempt are absent; the caller fills them as gaps.
func (r CollectionRepository) History(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]port.MetricBucket, error) {
	var out []port.MetricBucket
	err := r.conn(ctx).Raw(`
		SELECT date_bin(make_interval(secs => ?), started_at, ?) AS start,
		       count(*) AS attempts,
		       count(*) FILTER (WHERE result = 'failure') AS failures,
		       avg(cpu_percent) AS cpu_avg,   max(cpu_percent) AS cpu_max,
		       avg(mem_percent) AS mem_avg,   max(mem_percent) AS mem_max,
		       avg(swap_percent) AS swap_avg, max(swap_percent) AS swap_max,
		       avg(load1) AS load1_avg,       max(load1) AS load1_max,
		       avg(cpu_iowait_percent) AS iowait_avg, max(cpu_iowait_percent) AS iowait_max
		FROM collections
		WHERE server_id = ? AND started_at >= ? AND started_at < ?
		GROUP BY 1 ORDER BY 1`,
		bucket.Seconds(), from, serverID, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) Stats(ctx context.Context, serverID uint, from, to time.Time) (port.MetricStats, error) {
	var out port.MetricStats
	err := r.conn(ctx).Raw(`
		SELECT count(*) FILTER (WHERE result <> 'failure') AS samples,
		       avg(cpu_percent) AS cpu_avg,   max(cpu_percent) AS cpu_max,
		       avg(mem_percent) AS mem_avg,   max(mem_percent) AS mem_max,
		       avg(swap_percent) AS swap_avg, max(swap_percent) AS swap_max,
		       avg(load1) AS load1_avg,       max(load1) AS load1_max,
		       avg(cpu_iowait_percent) AS iowait_avg, max(cpu_iowait_percent) AS iowait_max
		FROM collections
		WHERE server_id = ? AND started_at >= ? AND started_at < ?`,
		serverID, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) FilesystemHistory(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]port.FilesystemBucket, error) {
	var out []port.FilesystemBucket
	err := r.conn(ctx).Raw(`
		SELECT mount_point,
		       date_bin(make_interval(secs => ?), collected_at, ?) AS start,
		       avg(used_percent) AS used_avg, max(used_percent) AS used_max,
		       max(inodes_percent) AS inodes_max
		FROM filesystem_samples
		WHERE server_id = ? AND collected_at >= ? AND collected_at < ?
		GROUP BY 1, 2 ORDER BY 1, 2`,
		bucket.Seconds(), from, serverID, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) LatestIO(ctx context.Context, serverID uint) ([]entity.DiskIOSample, []entity.NetSample, error) {
	var disks []entity.DiskIOSample
	err := r.conn(ctx).Where(`collection_id = (SELECT collection_id FROM disk_io_samples
		WHERE server_id = ? ORDER BY collected_at DESC LIMIT 1)`, serverID).Order("device").Find(&disks).Error
	if err != nil {
		return nil, nil, mapErr(err)
	}
	var nets []entity.NetSample
	err = r.conn(ctx).Where(`collection_id = (SELECT collection_id FROM net_samples
		WHERE server_id = ? ORDER BY collected_at DESC LIMIT 1)`, serverID).Order("interface").Find(&nets).Error
	return disks, nets, mapErr(err)
}

func (r CollectionRepository) DiskIOHistory(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]port.DiskIOBucket, error) {
	var out []port.DiskIOBucket
	err := r.conn(ctx).Raw(`
		SELECT device,
		       date_bin(make_interval(secs => ?), collected_at, ?) AS start,
		       avg(read_rate) AS read_avg, max(read_rate) AS read_max,
		       avg(write_rate) AS write_avg, max(write_rate) AS write_max
		FROM disk_io_samples
		WHERE server_id = ? AND collected_at >= ? AND collected_at < ?
		GROUP BY 1, 2 ORDER BY 1, 2`,
		bucket.Seconds(), from, serverID, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) NetHistory(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]port.NetBucket, error) {
	var out []port.NetBucket
	err := r.conn(ctx).Raw(`
		SELECT interface,
		       date_bin(make_interval(secs => ?), collected_at, ?) AS start,
		       avg(rx_rate) AS rx_avg, max(rx_rate) AS rx_max,
		       avg(tx_rate) AS tx_avg, max(tx_rate) AS tx_max,
		       sum(rx_errors) + sum(tx_errors) AS errors,
		       sum(rx_drops) + sum(tx_drops) AS drops
		FROM net_samples
		WHERE server_id = ? AND collected_at >= ? AND collected_at < ?
		GROUP BY 1, 2 ORDER BY 1, 2`,
		bucket.Seconds(), from, serverID, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) Trends(ctx context.Context, from, to time.Time, bucket time.Duration) ([]port.TrendPoint, error) {
	var out []port.TrendPoint
	err := r.conn(ctx).Raw(`
		SELECT c.server_id, date_bin(make_interval(secs => ?), c.started_at, ?) AS start,
		       avg(c.cpu_percent) AS cpu, avg(c.mem_percent) AS mem
		FROM collections c JOIN servers s ON s.id = c.server_id
		WHERE s.deleted_at IS NULL AND s.archived_at IS NULL AND c.started_at >= ? AND c.started_at < ?
		GROUP BY 1, 2 ORDER BY 1, 2`,
		bucket.Seconds(), from, from, to).Scan(&out).Error
	return out, mapErr(err)
}

// Reboots returns the boot times inside [from, to), derived from the
// uptime of each collection (boot = collection time - uptime) and rounded
// to the minute to absorb clock jitter between collections.
func (r CollectionRepository) Reboots(ctx context.Context, serverID uint, from, to time.Time) ([]time.Time, error) {
	var out []time.Time
	err := r.conn(ctx).Raw(`
		SELECT DISTINCT date_trunc('minute', started_at - make_interval(secs => uptime_seconds)) AS boot
		FROM collections
		WHERE server_id = ? AND uptime_seconds IS NOT NULL AND started_at >= ? AND started_at < ?
		  AND started_at - make_interval(secs => uptime_seconds) >= ?
		ORDER BY 1`, serverID, from, to, from).Scan(&out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) AttemptTimes(ctx context.Context, serverID uint, from, to time.Time) ([]time.Time, error) {
	var out []time.Time
	err := r.conn(ctx).Model(&entity.Collection{}).
		Where("server_id = ? AND started_at >= ? AND started_at < ?", serverID, from, to).
		Order("started_at").Pluck("started_at", &out).Error
	return out, mapErr(err)
}

func (r CollectionRepository) DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	for _, table := range []string{"filesystem_samples", "disk_io_samples", "net_samples"} {
		if _, err := deleteInBatches(ctx, r.DB, table, "collected_at < ?", cutoff); err != nil {
			return 0, err
		}
	}
	return deleteInBatches(ctx, r.DB, "collections", "started_at < ?", cutoff)
}
