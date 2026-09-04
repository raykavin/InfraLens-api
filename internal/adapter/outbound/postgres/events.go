package postgres

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// IncidentRepository implements port.IncidentRepository.
type IncidentRepository struct{ *DB }

var _ port.IncidentRepository = IncidentRepository{}

func (r IncidentRepository) Create(ctx context.Context, i *entity.Incident) error {
	return mapErr(r.conn(ctx).Omit("Server").Create(i).Error)
}

func (r IncidentRepository) Update(ctx context.Context, i *entity.Incident) error {
	return mapErr(r.conn(ctx).Omit("Server").Save(i).Error)
}

func (r IncidentRepository) GetByID(ctx context.Context, id uint) (*entity.Incident, error) {
	var i entity.Incident
	if err := r.conn(ctx).Preload("Server").First(&i, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &i, nil
}

func (r IncidentRepository) GetOpen(ctx context.Context, serverID uint) (*entity.Incident, error) {
	var i entity.Incident
	if err := r.conn(ctx).Where("server_id = ? AND status = ?", serverID, entity.IncidentOpen).Take(&i).Error; err != nil {
		return nil, mapErr(err)
	}
	return &i, nil
}

func (r IncidentRepository) Search(ctx context.Context, f port.IncidentFilter, page pagination.Page) (pagination.Result[entity.Incident], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.Incident{})
	if f.ServerID != nil {
		q = q.Where("server_id = ?", *f.ServerID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Cause != "" {
		q = q.Where("cause = ?", f.Cause)
	}
	if f.To != nil {
		q = q.Where("first_failure_at < ?", *f.To)
	}
	if f.From != nil {
		q = q.Where("(ended_at IS NULL OR ended_at >= ?)", *f.From)
	}
	var out []entity.Incident
	var total int64
	sorts := []pagination.Sort{{
		Field:     "first_failure_at",
		Direction: pagination.Desc,
	}, {
		Field:     "id",
		Direction: pagination.Desc,
	}}
	err := q.Preload("Server").Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&out).Error
	if err != nil {
		return pagination.Result[entity.Incident]{}, mapErr(err)
	}
	return pagination.NewResult(out, int(total), page), nil
}

func (r IncidentRepository) Overlapping(ctx context.Context, serverID uint, from, to time.Time) ([]entity.Incident, error) {
	var out []entity.Incident
	err := r.conn(ctx).Where("server_id = ? AND first_failure_at < ? AND (ended_at IS NULL OR ended_at >= ?)", serverID, to, from).
		Order("first_failure_at").Find(&out).Error
	return out, mapErr(err)
}

func (r IncidentRepository) DeleteResolvedBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	return deleteInBatches(ctx, r.DB, "incidents", "status = 'resolved' AND ended_at < ?", cutoff)
}

// AlertRepository implements port.AlertRepository.
type AlertRepository struct{ *DB }

var _ port.AlertRepository = AlertRepository{}

func (r AlertRepository) ListOpen(ctx context.Context, serverID uint) ([]entity.Alert, error) {
	var out []entity.Alert
	err := r.conn(ctx).Where("server_id = ? AND status = ?", serverID, entity.AlertOpen).Find(&out).Error
	return out, mapErr(err)
}

func (r AlertRepository) Create(ctx context.Context, a *entity.Alert) error {
	return mapErr(r.conn(ctx).Omit("Server").Create(a).Error)
}

func (r AlertRepository) Update(ctx context.Context, a *entity.Alert) error {
	return mapErr(r.conn(ctx).Omit("Server").Save(a).Error)
}

// outboxRow is a row of notification_outbox: an alert event waiting for
// the notification dispatcher.
type outboxRow struct {
	ID           uint64 `gorm:"primaryKey"`
	AlertEventID uint64
	CreatedAt    time.Time
}

func (outboxRow) TableName() string { return "notification_outbox" }

// AddEvent records the transition and queues it in the notification
// outbox in one transaction (the caller's, when there is one), so no
// transition is lost or notified without having happened.
func (r AlertRepository) AddEvent(ctx context.Context, e *entity.AlertEvent) error {
	return r.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := r.conn(ctx).Create(e).Error; err != nil {
			return mapErr(err)
		}
		return mapErr(r.conn(ctx).Create(&outboxRow{AlertEventID: e.ID}).Error)
	})
}

func (r AlertRepository) GetEvent(ctx context.Context, id uint64) (*entity.AlertEvent, error) {
	var e entity.AlertEvent
	if err := r.conn(ctx).First(&e, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &e, nil
}

func (r AlertRepository) GetByID(ctx context.Context, id uint) (*entity.Alert, error) {
	var a entity.Alert
	if err := r.conn(ctx).Preload("Server").First(&a, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &a, nil
}

func (r AlertRepository) Events(ctx context.Context, alertID uint) ([]entity.AlertEvent, error) {
	var out []entity.AlertEvent
	err := r.conn(ctx).Where("alert_id = ?", alertID).Order("occurred_at, id").Find(&out).Error
	return out, mapErr(err)
}

func (r AlertRepository) Search(ctx context.Context, f port.AlertFilter, page pagination.Page) (pagination.Result[entity.Alert], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.Alert{})
	if f.ServerID != nil {
		q = q.Where("alerts.server_id = ?", *f.ServerID)
	}
	if f.Status != "" {
		q = q.Where("alerts.status = ?", f.Status)
	}
	if f.Severity != "" {
		q = q.Where("alerts.severity = ?", f.Severity)
	}
	if f.Kind != "" {
		q = q.Where("alerts.kind = ?", f.Kind)
	}
	if f.Resource != nil {
		q = q.Where("alerts.resource = ?", *f.Resource)
	}
	if f.Query != "" {
		q = q.Joins("JOIN servers s ON s.id = alerts.server_id").
			Where("(s.name ILIKE ?"+likeEscape+" OR alerts.resource ILIKE ?"+likeEscape+")", likeTerm(f.Query), likeTerm(f.Query))
	}
	var out []entity.Alert
	var total int64
	sorts := []pagination.Sort{
		{
			Field:     "CASE alerts.status WHEN 'open' THEN 0 ELSE 1 END",
			Direction: pagination.Asc,
		},
		{
			Field:     "CASE alerts.severity WHEN 'critical' THEN 0 ELSE 1 END",
			Direction: pagination.Asc,
		},
		// Open alerts: longest-running first. Resolved: most recently resolved first.
		{
			Field:     "CASE WHEN alerts.status = 'open' THEN alerts.opened_at END",
			Direction: pagination.Asc,
		},
		{
			Field:     "alerts.resolved_at",
			Direction: pagination.Desc,
		},
		{
			Field:     "alerts.id",
			Direction: pagination.Desc,
		},
	}
	err := q.Preload("Server").
		Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&out).Error
	if err != nil {
		return pagination.Result[entity.Alert]{}, mapErr(err)
	}
	return pagination.NewResult(out, int(total), page), nil
}

func (r AlertRepository) CountOpen(ctx context.Context) (port.AlertCounts, error) {
	var c port.AlertCounts
	err := r.conn(ctx).Raw(`SELECT count(*) FILTER (WHERE severity = 'warning') AS warning,
		count(*) FILTER (WHERE severity = 'critical') AS critical
		FROM alerts WHERE status = 'open'`).Scan(&c).Error
	return c, mapErr(err)
}

func (r AlertRepository) DeleteResolvedBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	if _, err := deleteInBatches(ctx, r.DB, "alert_events",
		"alert_id IN (SELECT id FROM alerts WHERE status = 'resolved' AND resolved_at < ?)", cutoff); err != nil {
		return 0, err
	}
	return deleteInBatches(ctx, r.DB, "alerts", "status = 'resolved' AND resolved_at < ?", cutoff)
}

// OverviewReader implements port.OverviewReader.
type OverviewReader struct{ *DB }

var _ port.OverviewReader = OverviewReader{}

func (r OverviewReader) Overview(ctx context.Context) (port.Overview, error) {
	db := r.conn(ctx)
	var o port.Overview
	// Scanned into a flat struct: GORM cannot parse Overview's map field.
	var res struct{ CPUAvg, CPUMax, MemoryAvg, MemoryMax, DiskAvg, DiskMax *float64 }
	// Resource indicators only from servers whose latest sample is valid.
	err := db.Raw(`SELECT avg(ss.cpu_percent) AS cpu_avg, max(ss.cpu_percent) AS cpu_max,
		avg(ss.memory_percent) AS memory_avg, max(ss.memory_percent) AS memory_max,
		avg(ss.disk_max_percent) AS disk_avg, max(ss.disk_max_percent) AS disk_max
		FROM servers s JOIN server_statuses ss ON ss.server_id = s.id
		WHERE s.deleted_at IS NULL AND s.archived_at IS NULL
		  AND ss.state IN ('up', 'degraded')`).Scan(&res).Error
	if err != nil {
		return o, mapErr(err)
	}
	o.CPUAvg, o.CPUMax, o.MemoryAvg, o.MemoryMax, o.DiskAvg, o.DiskMax =
		res.CPUAvg, res.CPUMax, res.MemoryAvg, res.MemoryMax, res.DiskAvg, res.DiskMax
	var states []struct {
		State string
		N     int
	}
	err = db.Raw(`SELECT COALESCE(ss.state, 'pending') AS state, count(*) AS n
		FROM servers s LEFT JOIN server_statuses ss ON ss.server_id = s.id
		WHERE s.deleted_at IS NULL AND s.archived_at IS NULL GROUP BY 1`).Scan(&states).Error
	if err != nil {
		return o, mapErr(err)
	}
	o.ByState = map[string]int{}
	for _, s := range states {
		o.ByState[s.State] = s.N
		o.Servers += s.N
	}
	var extra struct {
		LastCollectionAt *time.Time
		OpenIncidents    int
	}
	err = db.Raw(`SELECT (SELECT max(last_collection_at) FROM server_statuses) AS last_collection_at,
		(SELECT count(*) FROM incidents WHERE status = 'open') AS open_incidents`).Scan(&extra).Error
	if err != nil {
		return o, mapErr(err)
	}
	o.LastCollectionAt, o.OpenIncidents = extra.LastCollectionAt, extra.OpenIncidents
	var oldest struct{ At *time.Time }
	err = db.Raw(`SELECT min(first_failure_at) AS at FROM incidents WHERE status = 'open'`).Scan(&oldest).Error
	if err != nil {
		return o, mapErr(err)
	}
	o.OldestIncidentAt = oldest.At
	err = db.Raw(`SELECT count(*) AS total,
		count(*) FILTER (WHERE c.state = 'running') AS running,
		count(*) FILTER (WHERE c.state <> 'running') AS stopped,
		count(*) FILTER (WHERE c.health = 'unhealthy') AS unhealthy
		FROM containers c JOIN servers s ON s.id = c.server_id
		WHERE c.removed_at IS NULL AND s.deleted_at IS NULL AND s.archived_at IS NULL
		  AND s.docker_enabled AND s.monitoring_enabled`).Scan(&o.Containers).Error
	if err != nil {
		return o, mapErr(err)
	}
	o.Pressure = map[string][]port.Pressure{}
	// Column names come from this fixed map, never from input.
	for key, col := range map[string]string{"cpu": "ss.cpu_percent", "memory": "ss.memory_percent", "disk": "ss.disk_max_percent"} {
		var rows []port.Pressure
		err = db.Raw(`SELECT s.id AS server_id, s.name, ` + col + ` AS value, ss.disk_max_mount AS mount
			FROM servers s JOIN server_statuses ss ON ss.server_id = s.id
			WHERE s.deleted_at IS NULL AND s.archived_at IS NULL AND ss.state IN ('up', 'degraded')
			  AND ` + col + ` IS NOT NULL
			ORDER BY ` + col + ` DESC, s.name LIMIT 3`).Scan(&rows).Error
		if err != nil {
			return o, mapErr(err)
		}
		if key != "disk" {
			for i := range rows {
				rows[i].Mount = ""
			}
		}
		o.Pressure[key] = orEmptySlice(rows)
	}
	o.Alerts, err = AlertRepository(r).CountOpen(ctx)
	return o, err
}

func orEmptySlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
