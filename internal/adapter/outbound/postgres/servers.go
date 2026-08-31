package postgres

import (
	"context"
	"encoding/json"

	"github.com/raykavin/gobox/pagination"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// ServerRepository implements port.ServerRepository.
type ServerRepository struct{ *DB }

var _ port.ServerRepository = ServerRepository{}

func (r ServerRepository) Create(ctx context.Context, s *entity.Server) error {
	return mapErr(r.conn(ctx).Omit(clause.Associations).Create(s).Error)
}

func (r ServerRepository) Update(ctx context.Context, s *entity.Server) error {
	return mapErr(r.conn(ctx).Omit(clause.Associations).Save(s).Error)
}

func (r ServerRepository) GetByID(ctx context.Context, id uint) (*entity.Server, error) {
	var s entity.Server
	if err := r.conn(ctx).Preload("Credential").First(&s, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

// sortColumns whitelists sort keys; NULL metrics sort as the lowest value.
var sortColumns = map[string]string{
	port.ServerSortName:           "lower(servers.name)",
	port.ServerSortState:          "COALESCE(ss.state, 'pending')",
	port.ServerSortCPU:            "COALESCE(ss.cpu_percent, -1)",
	port.ServerSortMemory:         "COALESCE(ss.memory_percent, -1)",
	port.ServerSortDisk:           "COALESCE(ss.disk_max_percent, -1)",
	port.ServerSortLastCollection: "COALESCE(ss.last_collection_at, 'epoch')",
	port.ServerSortCreated:        "servers.created_at",
}

func (r ServerRepository) Search(ctx context.Context, f port.ServerFilter, page pagination.Page, sorts []pagination.Sort) (pagination.Result[port.ServerListItem], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.Server{}).
		Joins("LEFT JOIN server_statuses ss ON ss.server_id = servers.id")
	switch {
	case f.ArchivedOnly:
		q = q.Where("servers.archived_at IS NOT NULL")
	case !f.IncludeArchived:
		q = q.Where("servers.archived_at IS NULL")
	}
	if f.Query != "" {
		t := likeTerm(f.Query)
		q = q.Where("(servers.name ILIKE ?"+likeEscape+" OR servers.host ILIKE ?"+likeEscape+
			" OR servers.description ILIKE ?"+likeEscape+")", t, t, t)
	}
	if len(f.States) > 0 {
		q = q.Where("COALESCE(ss.state, 'pending') IN ?", f.States)
	}
	if len(f.Tags) > 0 {
		b, _ := json.Marshal(vo.NormalizeTags(f.Tags)) // []string always marshals
		q = q.Where("servers.tags @> ?::jsonb", string(b))
	}
	if f.CredentialID != nil {
		q = q.Where("servers.credential_id = ?", *f.CredentialID)
	}
	if f.Severity != "" {
		q = q.Where("EXISTS (SELECT 1 FROM alerts a WHERE a.server_id = servers.id AND a.status = 'open' AND a.severity = ?)", f.Severity)
	}
	if f.ProblemsOnly {
		q = q.Where(`(COALESCE(ss.state, 'pending') IN ('degraded', 'unreachable', 'auth_error')
			OR EXISTS (SELECT 1 FROM alerts a WHERE a.server_id = servers.id AND a.status = 'open'))`)
	}

	var safe []pagination.Sort
	for _, s := range sorts {
		if col, ok := sortColumns[s.Field]; ok {
			safe = append(safe, pagination.Sort{
				Field:     col,
				Direction: s.Direction,
			})
		}
	}
	if len(safe) == 0 {
		safe = []pagination.Sort{{
			Field:     sortColumns[port.ServerSortName],
			Direction: pagination.Asc,
		}}
	}
	safe = append(safe, pagination.Sort{
		Field:     "servers.id",
		Direction: pagination.Asc,
	})

	var total int64
	var servers []entity.Server
	err := q.Preload("Credential").
		Scopes(pagination.Scope(pagination.NewQuery(page, nil, safe), &total)).
		Find(&servers).Error
	if err != nil {
		return pagination.Result[port.ServerListItem]{}, mapErr(err)
	}
	items, err := r.decorate(ctx, servers)
	if err != nil {
		return pagination.Result[port.ServerListItem]{}, err
	}
	return pagination.NewResult(items, int(total), page), nil
}

// decorate attaches statuses and open alert counts to a page of servers.
func (r ServerRepository) decorate(ctx context.Context, servers []entity.Server) ([]port.ServerListItem, error) {
	ids := make([]uint, len(servers))
	for i, s := range servers {
		ids[i] = s.ID
	}
	var statuses []entity.ServerStatus
	if err := r.conn(ctx).Where("server_id IN ?", ids).Find(&statuses).Error; err != nil {
		return nil, mapErr(err)
	}
	byID := map[uint]*entity.ServerStatus{}
	for i := range statuses {
		byID[statuses[i].ServerID] = &statuses[i]
	}
	var counts []struct {
		ServerID uint
		Severity string
		N        int
	}
	err := r.conn(ctx).Model(&entity.Alert{}).Select("server_id, severity, count(*) AS n").
		Where("status = ? AND server_id IN ?", entity.AlertOpen, ids).
		Group("server_id, severity").Scan(&counts).Error
	if err != nil {
		return nil, mapErr(err)
	}
	var dockers []entity.DockerStatus
	if err := r.conn(ctx).Where("server_id IN ?", ids).Find(&dockers).Error; err != nil {
		return nil, mapErr(err)
	}
	dockerByID := map[uint]*entity.DockerStatus{}
	for i := range dockers {
		dockerByID[dockers[i].ServerID] = &dockers[i]
	}
	items := make([]port.ServerListItem, len(servers))
	for i, s := range servers {
		items[i] = port.ServerListItem{
			Server: s,
			Status: byID[s.ID],
			Docker: dockerByID[s.ID],
		}
	}
	for _, c := range counts {
		for i := range items {
			if items[i].Server.ID != c.ServerID {
				continue
			}
			if c.Severity == string(vo.SeverityCritical) {
				items[i].OpenCriticals = c.N
			} else {
				items[i].OpenWarnings = c.N
			}
		}
	}
	return items, nil
}

func (r ServerRepository) ListMonitored(ctx context.Context) ([]entity.Server, error) {
	var out []entity.Server
	err := r.conn(ctx).Where("monitoring_enabled AND archived_at IS NULL").Order("id").Find(&out).Error
	return out, mapErr(err)
}

func (r ServerRepository) ListDockerMonitored(ctx context.Context) ([]entity.Server, error) {
	var out []entity.Server
	err := r.conn(ctx).Where("monitoring_enabled AND docker_enabled AND archived_at IS NULL").Order("id").Find(&out).Error
	return out, mapErr(err)
}

func (r ServerRepository) ListByCredential(ctx context.Context, credentialID uint) ([]entity.Server, error) {
	var out []entity.Server
	err := r.conn(ctx).Where("credential_id = ?", credentialID).Order("lower(name)").Find(&out).Error
	return out, mapErr(err)
}

func (r ServerRepository) ListTags(ctx context.Context) ([]string, error) {
	var tags []string
	err := r.conn(ctx).Raw(`SELECT DISTINCT t FROM servers, jsonb_array_elements_text(tags) AS t
		WHERE deleted_at IS NULL ORDER BY t`).Scan(&tags).Error
	return tags, mapErr(err)
}

// StatusRepository implements port.StatusRepository.
type StatusRepository struct{ *DB }

var _ port.StatusRepository = StatusRepository{}

func (r StatusRepository) Get(ctx context.Context, serverID uint) (*entity.ServerStatus, error) {
	var st entity.ServerStatus
	err := r.conn(ctx).Where("server_id = ?", serverID).Take(&st).Error
	if err == gorm.ErrRecordNotFound {
		return &entity.ServerStatus{
			ServerID: serverID,
			State:    vo.AvailabilityPending,
		}, nil
	}
	if err != nil {
		return nil, mapErr(err)
	}
	return &st, nil
}

func (r StatusRepository) Save(ctx context.Context, st *entity.ServerStatus) error {
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(st).Error)
}
