package postgres

import (
	"context"
	"time"

	"gorm.io/gorm/clause"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// UserRepository implements port.UserRepository.
type UserRepository struct{ *DB }

var _ port.UserRepository = UserRepository{}

func (r UserRepository) Upsert(ctx context.Context, u *entity.User) error {
	err := r.conn(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "issuer"}, {Name: "subject"}},
		DoUpdates: clause.AssignmentColumns([]string{"name", "email", "username", "roles", "roles_checked_at", "last_login_at", "updated_at"}),
	}).Create(u).Error
	if err != nil {
		return mapErr(err)
	}
	// ON CONFLICT doesn't return the existing id on every driver path: read it back.
	return mapErr(r.conn(ctx).Where("issuer = ? AND subject = ?", u.Issuer, u.Subject).Take(u).Error)
}

func (r UserRepository) Get(ctx context.Context, id uint) (*entity.User, error) {
	var u entity.User
	if err := r.conn(ctx).Take(&u, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &u, nil
}

func (r UserRepository) UpdateRoles(ctx context.Context, id uint, roles []string, at time.Time) error {
	return mapErr(r.conn(ctx).Model(&entity.User{}).Where("id = ?", id).
		Updates(map[string]any{"roles": entity.Roles(roles), "roles_checked_at": at, "updated_at": at}).Error)
}

func (r UserRepository) List(ctx context.Context) ([]entity.User, error) {
	var out []entity.User
	err := r.conn(ctx).Order("lower(name), id").Find(&out).Error
	return out, mapErr(err)
}

// SessionRepository implements port.SessionRepository.
type SessionRepository struct{ *DB }

var _ port.SessionRepository = SessionRepository{}

func (r SessionRepository) Create(ctx context.Context, s *entity.AuthSession) error {
	return mapErr(r.conn(ctx).Create(s).Error)
}

func (r SessionRepository) GetByTokenHash(ctx context.Context, hash []byte) (*entity.AuthSession, error) {
	var s entity.AuthSession
	if err := r.conn(ctx).Where("token_hash = ?", hash).Take(&s).Error; err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

func (r SessionRepository) GetForUpdate(ctx context.Context, id uint) (*entity.AuthSession, error) {
	var s entity.AuthSession
	if err := r.conn(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&s, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &s, nil
}

func (r SessionRepository) Update(ctx context.Context, s *entity.AuthSession) error {
	return mapErr(r.conn(ctx).Save(s).Error)
}

func (r SessionRepository) Touch(ctx context.Context, id uint, at time.Time) error {
	return mapErr(r.conn(ctx).Model(&entity.AuthSession{}).Where("id = ?", id).Update("last_seen_at", at).Error)
}

func (r SessionRepository) Delete(ctx context.Context, id uint) error {
	return mapErr(r.conn(ctx).Delete(&entity.AuthSession{}, id).Error)
}

func (r SessionRepository) DeleteByUser(ctx context.Context, userID uint) error {
	return mapErr(r.conn(ctx).Where("user_id = ?", userID).Delete(&entity.AuthSession{}).Error)
}

func (r SessionRepository) DeleteExpired(ctx context.Context, now, idleCutoff time.Time) (int64, error) {
	res := r.conn(ctx).Where("expires_at <= ? OR last_seen_at < ?", now, idleCutoff).Delete(&entity.AuthSession{})
	return res.RowsAffected, mapErr(res.Error)
}

// LoginRequestRepository implements port.LoginRequestRepository.
type LoginRequestRepository struct{ *DB }

var _ port.LoginRequestRepository = LoginRequestRepository{}

func (r LoginRequestRepository) Create(ctx context.Context, req *entity.LoginRequest) error {
	return mapErr(r.conn(ctx).Create(req).Error)
}

func (r LoginRequestRepository) Take(ctx context.Context, stateHash []byte) (*entity.LoginRequest, error) {
	var req entity.LoginRequest
	// DELETE ... RETURNING makes the request single use even under concurrent callbacks.
	res := r.conn(ctx).Clauses(clause.Returning{}).Where("state_hash = ?", stateHash).Delete(&req)
	if res.Error != nil {
		return nil, mapErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return nil, mapErr(gormNotFound)
	}
	return &req, nil
}

func (r LoginRequestRepository) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	res := r.conn(ctx).Where("expires_at <= ?", now).Delete(&entity.LoginRequest{})
	return res.RowsAffected, mapErr(res.Error)
}
