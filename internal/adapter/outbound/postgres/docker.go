package postgres

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// DockerStatusRepository implements port.DockerStatusRepository.
type DockerStatusRepository struct{ *DB }

var _ port.DockerStatusRepository = DockerStatusRepository{}

func (r DockerStatusRepository) Get(ctx context.Context, serverID uint) (*entity.DockerStatus, error) {
	var st entity.DockerStatus
	err := r.conn(ctx).Where("server_id = ?", serverID).Take(&st).Error
	if err == gorm.ErrRecordNotFound {
		return &entity.DockerStatus{
			ServerID: serverID,
			State:    entity.DockerPending,
		}, nil
	}
	if err != nil {
		return nil, mapErr(err)
	}
	return &st, nil
}

func (r DockerStatusRepository) Save(ctx context.Context, st *entity.DockerStatus) error {
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(st).Error)
}

// ContainerRepository implements port.ContainerRepository.
type ContainerRepository struct{ *DB }

var _ port.ContainerRepository = ContainerRepository{}

func (r ContainerRepository) ListForReconcile(ctx context.Context, serverID uint, since time.Time) ([]entity.Container, error) {
	var out []entity.Container
	err := r.conn(ctx).Where("server_id = ? AND (removed_at IS NULL OR removed_at >= ?)", serverID, since).
		Order("id").Find(&out).Error
	return out, mapErr(err)
}

func (r ContainerRepository) Save(ctx context.Context, c *entity.Container) error {
	return mapErr(r.conn(ctx).Omit(clause.Associations).Save(c).Error)
}

func (r ContainerRepository) InsertSamples(ctx context.Context, s []entity.ContainerSample) error {
	if len(s) == 0 {
		return nil
	}
	return mapErr(r.conn(ctx).CreateInBatches(s, 500).Error)
}

func (r ContainerRepository) InsertEvents(ctx context.Context, e []entity.ContainerEvent) error {
	if len(e) == 0 {
		return nil
	}
	return mapErr(r.conn(ctx).CreateInBatches(e, 500).Error)
}

func (r ContainerRepository) RestartsSince(ctx context.Context, serverID uint, since time.Time) (map[string]int, error) {
	var rows []struct {
		IdentityKey string
		N           int
	}
	err := r.conn(ctx).Model(&entity.ContainerEvent{}).Select("identity_key, sum(count) AS n").
		Where("server_id = ? AND kind = 'restarted' AND occurred_at >= ?", serverID, since).
		Group("identity_key").Scan(&rows).Error
	out := make(map[string]int, len(rows))
	for _, row := range rows {
		out[row.IdentityKey] = row.N
	}
	return out, mapErr(err)
}

func (r ContainerRepository) Policies(ctx context.Context, serverID uint) ([]entity.ContainerPolicy, error) {
	var out []entity.ContainerPolicy
	err := r.conn(ctx).Where("server_id = ?", serverID).Find(&out).Error
	return out, mapErr(err)
}

func (r ContainerRepository) SavePolicy(ctx context.Context, p *entity.ContainerPolicy) error {
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "server_id"}, {Name: "identity_key"}},
		DoUpdates: clause.AssignmentColumns([]string{"expect_running", "ignore_alerts", "unhealthy_alerts", "updated_at"}),
	}).Create(p).Error)
}

func (r ContainerRepository) GetByID(ctx context.Context, id uint) (*entity.Container, error) {
	var c entity.Container
	if err := r.conn(ctx).Preload("Server").Take(&c, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &c, nil
}

var containerSortColumns = map[string]string{
	port.ContainerSortName:     "lower(containers.name)",
	port.ContainerSortServer:   "lower(s.name)",
	port.ContainerSortState:    "containers.state",
	port.ContainerSortCPU:      "COALESCE(containers.cpu_percent, -1)",
	port.ContainerSortMemory:   "COALESCE(containers.mem_used_bytes, -1)",
	port.ContainerSortRestarts: "containers.restart_count",
	port.ContainerSortLastSeen: "containers.last_seen_at",
}

func (r ContainerRepository) Search(ctx context.Context, f port.ContainerFilter, page pagination.Page, sorts []pagination.Sort) (pagination.Result[port.ContainerListItem], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.Container{}).
		Joins("JOIN servers s ON s.id = containers.server_id AND s.deleted_at IS NULL AND s.archived_at IS NULL").
		Joins("LEFT JOIN container_policies cp ON cp.server_id = containers.server_id AND cp.identity_key = containers.identity_key")
	if !f.IncludeRemoved {
		q = q.Where("containers.removed_at IS NULL")
	}
	if f.ServerID != nil {
		q = q.Where("containers.server_id = ?", *f.ServerID)
	}
	if f.Query != "" {
		t := likeTerm(f.Query)
		q = q.Where("(containers.name ILIKE ?"+likeEscape+" OR containers.image ILIKE ?"+likeEscape+
			" OR containers.compose_project ILIKE ?"+likeEscape+" OR containers.compose_service ILIKE ?"+likeEscape+
			" OR s.name ILIKE ?"+likeEscape+")", t, t, t, t, t)
	}
	if len(f.States) > 0 {
		q = q.Where("containers.state IN ?", f.States)
	}
	if f.Health != "" {
		q = q.Where("containers.health = ?", f.Health)
	}
	if f.ProblemsOnly {
		q = q.Where(`(containers.health = 'unhealthy' OR containers.state IN ('restarting', 'dead')
			OR (COALESCE(cp.expect_running, false) AND containers.state <> 'running'))`)
	}
	var safe []pagination.Sort
	for _, s := range sorts {
		if col, ok := containerSortColumns[s.Field]; ok {
			safe = append(safe, pagination.Sort{
				Field:     col,
				Direction: s.Direction,
			})
		}
	}
	if len(safe) == 0 {
		safe = []pagination.Sort{{
			Field:     "lower(s.name)",
			Direction: pagination.Asc,
		},
			{
				Field:     "containers.compose_project",
				Direction: pagination.Asc,
			}, {
				Field:     "lower(containers.name)",
				Direction: pagination.Asc,
			}}
	}
	safe = append(safe, pagination.Sort{
		Field:     "containers.id",
		Direction: pagination.Asc,
	})

	var total int64
	var rows []entity.Container
	err := q.Preload("Server").Scopes(pagination.Scope(pagination.NewQuery(page, nil, safe), &total)).Find(&rows).Error
	if err != nil {
		return pagination.Result[port.ContainerListItem]{}, mapErr(err)
	}
	items, err := r.decorate(ctx, rows)
	if err != nil {
		return pagination.Result[port.ContainerListItem]{}, err
	}
	return pagination.NewResult(items, int(total), page), nil
}

// decorate attaches preferences and the Docker status of each server.
func (r ContainerRepository) decorate(ctx context.Context, rows []entity.Container) ([]port.ContainerListItem, error) {
	items := make([]port.ContainerListItem, len(rows))
	if len(rows) == 0 {
		return items, nil
	}
	serverIDs := make([]uint, 0, len(rows))
	for _, c := range rows {
		serverIDs = append(serverIDs, c.ServerID)
	}
	var policies []entity.ContainerPolicy
	if err := r.conn(ctx).Where("server_id IN ?", serverIDs).Find(&policies).Error; err != nil {
		return nil, mapErr(err)
	}
	var statuses []entity.DockerStatus
	if err := r.conn(ctx).Where("server_id IN ?", serverIDs).Find(&statuses).Error; err != nil {
		return nil, mapErr(err)
	}
	type key struct {
		server uint
		id     string
	}
	pol := map[key]entity.ContainerPolicy{}
	for _, p := range policies {
		pol[key{p.ServerID, p.IdentityKey}] = p
	}
	st := map[uint]entity.DockerStatus{}
	for _, s := range statuses {
		st[s.ServerID] = s
	}
	for i, c := range rows {
		p := pol[key{c.ServerID, c.IdentityKey}]
		s, ok := st[c.ServerID]
		if !ok {
			s.State = entity.DockerPending
		}
		items[i] = port.ContainerListItem{
			Container:           c,
			ExpectRunning:       p.ExpectRunning,
			IgnoreAlerts:        p.IgnoreAlerts,
			UnhealthyAlerts:     p.UnhealthyAlerts,
			DockerState:         s.State,
			DockerLastSuccessAt: s.LastSuccessAt,
		}
	}
	return items, nil
}

func (r ContainerRepository) Events(ctx context.Context, containerID uint, limit int) ([]entity.ContainerEvent, error) {
	var out []entity.ContainerEvent
	err := r.conn(ctx).Where("container_id = ?", containerID).Order("occurred_at DESC, id DESC").Limit(limit).Find(&out).Error
	return out, mapErr(err)
}

func (r ContainerRepository) History(ctx context.Context, containerID uint, from, to time.Time, bucket time.Duration) ([]port.ContainerBucket, error) {
	var out []port.ContainerBucket
	err := r.conn(ctx).Raw(`
		SELECT date_bin(make_interval(secs => ?), collected_at, ?) AS start,
		       count(*) AS samples,
		       avg(cpu_percent) AS cpu_avg,         max(cpu_percent) AS cpu_max,
		       avg(mem_used_bytes) AS mem_avg,      max(mem_used_bytes) AS mem_max,
		       max(mem_percent) AS mem_pct_max,
		       avg(net_rx_rate) AS net_rx_rate,     avg(net_tx_rate) AS net_tx_rate,
		       avg(blk_read_rate) AS blk_read_rate, avg(blk_write_rate) AS blk_write_rate,
		       max(pids) AS pids_max
		FROM container_samples
		WHERE container_id = ? AND collected_at >= ? AND collected_at < ?
		GROUP BY 1 ORDER BY 1`,
		bucket.Seconds(), from, containerID, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r ContainerRepository) LatestByIdentity(ctx context.Context, refs []port.IdentityRef) (map[port.IdentityRef]uint, error) {
	out := map[port.IdentityRef]uint{}
	if len(refs) == 0 {
		return out, nil
	}
	pairs := make([][]any, len(refs))
	for i, ref := range refs {
		pairs[i] = []any{ref.ServerID, ref.Key}
	}
	var rows []struct {
		ServerID    uint
		IdentityKey string
		ID          uint
	}
	err := r.conn(ctx).Raw(`SELECT server_id, identity_key, max(id) AS id FROM containers
		WHERE (server_id, identity_key) IN ? GROUP BY 1, 2`, pairs).Scan(&rows).Error
	if err != nil {
		return nil, mapErr(err)
	}
	for _, row := range rows {
		out[port.IdentityRef{
			ServerID: row.ServerID,
			Key:      row.IdentityKey,
		}] = row.ID
	}
	return out, nil
}

func (r ContainerRepository) Trends(ctx context.Context, ids []uint, from, to time.Time, bucket time.Duration) ([]port.ContainerTrendPoint, error) {
	var out []port.ContainerTrendPoint
	if len(ids) == 0 {
		return out, nil
	}
	err := r.conn(ctx).Raw(`
		SELECT container_id, date_bin(make_interval(secs => ?), collected_at, ?) AS start,
		       avg(cpu_percent) AS cpu, avg(mem_used_bytes) AS mem
		FROM container_samples
		WHERE container_id IN ? AND collected_at >= ? AND collected_at < ?
		GROUP BY 1, 2 ORDER BY 1, 2`,
		bucket.Seconds(), from, ids, from, to).Scan(&out).Error
	return out, mapErr(err)
}

func (r ContainerRepository) DeleteSamplesBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	return deleteInBatches(ctx, r.DB, "container_samples", "collected_at < ?", cutoff)
}

func (r ContainerRepository) DeleteEventsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	n, err := deleteInBatches(ctx, r.DB, "container_events", "occurred_at < ?", cutoff)
	if err != nil {
		return n, err
	}
	m, err := deleteInBatches(ctx, r.DB, "containers", "removed_at < ?", cutoff)
	return n + m, err
}
