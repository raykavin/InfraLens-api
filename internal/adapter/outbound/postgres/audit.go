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

var gormNotFound = gorm.ErrRecordNotFound

// AuditRepository implements port.AuditRepository.
type AuditRepository struct{ *DB }

var _ port.AuditRepository = AuditRepository{}

func (r AuditRepository) Insert(ctx context.Context, e *entity.AuditEvent) error {
	return mapErr(r.conn(ctx).Create(e).Error)
}

func (r AuditRepository) Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.AuditEvent], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.AuditEvent{})
	if query != "" {
		t := likeTerm(query)
		q = q.Where("(operation ILIKE ?"+likeEscape+" OR target_label ILIKE ?"+likeEscape+" OR actor ILIKE ?"+likeEscape+")", t, t, t)
	}
	var out []entity.AuditEvent
	var total int64
	sorts := []pagination.Sort{{
		Field:     "occurred_at",
		Direction: pagination.Desc,
	}, {
		Field:     "id",
		Direction: pagination.Desc,
	}}
	if err := q.Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&out).Error; err != nil {
		return pagination.Result[entity.AuditEvent]{}, mapErr(err)
	}
	return pagination.NewResult(out, int(total), page), nil
}

func (r AuditRepository) DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	return deleteInBatches(ctx, r.DB, "audit_events", "occurred_at < ?", cutoff)
}

// KeyInstallationRepository implements port.KeyInstallationRepository.
type KeyInstallationRepository struct{ *DB }

var _ port.KeyInstallationRepository = KeyInstallationRepository{}

func (r KeyInstallationRepository) Upsert(ctx context.Context, k *entity.KeyInstallation) error {
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "server_id"}, {Name: "credential_id"}, {Name: "remote_user"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"status", "last_error", "installed_at", "verified_at", "removed_at", "updated_at",
		}),
	}).Create(k).Error)
}

func (r KeyInstallationRepository) ListByServer(ctx context.Context, serverID uint) ([]entity.KeyInstallation, error) {
	var out []entity.KeyInstallation
	err := r.conn(ctx).Where("server_id = ?", serverID).Order("updated_at DESC").Find(&out).Error
	return out, mapErr(err)
}

func (r KeyInstallationRepository) ListByCredential(ctx context.Context, credentialID uint) ([]entity.KeyInstallation, error) {
	var out []entity.KeyInstallation
	err := r.conn(ctx).Where("credential_id = ?", credentialID).Order("updated_at DESC").Find(&out).Error
	return out, mapErr(err)
}
