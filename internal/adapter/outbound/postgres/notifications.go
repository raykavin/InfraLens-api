package postgres

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"
	"gorm.io/gorm/clause"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// WebhookRepository implements port.WebhookRepository.
type WebhookRepository struct{ *DB }

var _ port.WebhookRepository = WebhookRepository{}

func (r WebhookRepository) Create(ctx context.Context, w *entity.Webhook) error {
	return mapErr(r.conn(ctx).Create(w).Error)
}

func (r WebhookRepository) Update(ctx context.Context, w *entity.Webhook) error {
	return mapErr(r.conn(ctx).Save(w).Error)
}

func (r WebhookRepository) GetByID(ctx context.Context, id uint) (*entity.Webhook, error) {
	var w entity.Webhook
	if err := r.conn(ctx).First(&w, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &w, nil
}

func (r WebhookRepository) Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.Webhook], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.Webhook{})
	if query != "" {
		t := likeTerm(query)
		q = q.Where("(name ILIKE ?"+likeEscape+" OR description ILIKE ?"+likeEscape+" OR url ILIKE ?"+likeEscape+")", t, t, t)
	}
	var list []entity.Webhook
	var total int64
	sorts := []pagination.Sort{{
		Field:     "lower(name)",
		Direction: pagination.Asc,
	}, {
		Field:     "id",
		Direction: pagination.Asc,
	}}
	if err := q.Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&list).Error; err != nil {
		return pagination.Result[entity.Webhook]{}, mapErr(err)
	}
	return pagination.NewResult(list, int(total), page), nil
}

// Delete removes the webhook and its encrypted secret for good.
func (r WebhookRepository) Delete(ctx context.Context, id uint) error {
	res := r.conn(ctx).Delete(&entity.Webhook{}, id)
	if res.Error == nil && res.RowsAffected == 0 {
		return mapErr(gormNotFound)
	}
	return mapErr(res.Error)
}

// PushRepository implements port.PushRepository.
type PushRepository struct{ *DB }

var _ port.PushRepository = PushRepository{}

func (r PushRepository) Save(ctx context.Context, s *entity.PushSubscription) error {
	err := r.conn(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "token_hash"}},
		DoUpdates: clause.AssignmentColumns([]string{"user_id", "token", "label",
			"created_at", "last_success_at", "last_failure_at", "last_error"}),
	}).Create(s).Error
	return mapErr(err)
}

func (r PushRepository) ListByUser(ctx context.Context, userID uint) ([]entity.PushSubscription, error) {
	var list []entity.PushSubscription
	err := r.conn(ctx).Where("user_id = ?", userID).Order("created_at, id").Find(&list).Error
	return list, mapErr(err)
}

func (r PushRepository) GetByID(ctx context.Context, id uint) (*entity.PushSubscription, error) {
	var s entity.PushSubscription
	if err := r.conn(ctx).First(&s, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

func (r PushRepository) Delete(ctx context.Context, id uint) error {
	res := r.conn(ctx).Delete(&entity.PushSubscription{}, id)
	if res.Error == nil && res.RowsAffected == 0 {
		return mapErr(gormNotFound)
	}
	return mapErr(res.Error)
}

func (r PushRepository) RecordResult(ctx context.Context, id uint, at time.Time, errMsg string) error {
	set := map[string]any{"last_success_at": at}
	if errMsg != "" {
		set = map[string]any{"last_failure_at": at, "last_error": errMsg}
	}
	return mapErr(r.conn(ctx).Model(&entity.PushSubscription{}).Where("id = ?", id).Updates(set).Error)
}

func (r PushRepository) DeleteOwnedByHash(ctx context.Context, userID uint, tokenHash []byte) error {
	return mapErr(r.conn(ctx).Where("user_id = ? AND token_hash = ?", userID, tokenHash).
		Delete(&entity.PushSubscription{}).Error)
}
