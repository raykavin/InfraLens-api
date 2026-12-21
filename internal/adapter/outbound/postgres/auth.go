package postgres

import (
	"context"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// UserRepository implements port.UserRepository.
type UserRepository struct{ *DB }

var _ port.UserRepository = UserRepository{}

func (r UserRepository) Create(ctx context.Context, u *entity.User) error {
	return mapErr(r.conn(ctx).Create(u).Error)
}

func (r UserRepository) Get(ctx context.Context, id uint) (*entity.User, error) {
	var u entity.User
	if err := r.conn(ctx).Take(&u, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &u, nil
}

func (r UserRepository) GetByUsername(ctx context.Context, username string) (*entity.User, error) {
	var u entity.User
	if err := r.conn(ctx).Where("username = ?", username).Take(&u).Error; err != nil {
		return nil, mapErr(err)
	}
	return &u, nil
}

func (r UserRepository) List(ctx context.Context) ([]entity.User, error) {
	var out []entity.User
	err := r.conn(ctx).Order("lower(name), username, id").Find(&out).Error
	return out, mapErr(err)
}

func (r UserRepository) Update(ctx context.Context, u *entity.User) error {
	return mapErr(r.conn(ctx).Save(u).Error)
}

func (r UserRepository) RecordFailure(ctx context.Context, id uint, failures int, lockedUntil *time.Time) error {
	return mapErr(r.conn(ctx).Model(&entity.User{}).Where("id = ?", id).
		Updates(map[string]any{"failed_logins": failures, "locked_until": lockedUntil}).Error)
}

func (r UserRepository) RecordLogin(ctx context.Context, id uint, at time.Time) error {
	return mapErr(r.conn(ctx).Model(&entity.User{}).Where("id = ?", id).
		Updates(map[string]any{"failed_logins": 0, "locked_until": nil, "last_login_at": at}).Error)
}

// adminsLock is the advisory lock key of the changes to who administers
// the platform (any constant unique to it): two first accesses can't both
// create an administrator, and two administrators demoted at once can't
// leave none.
const adminsLock = 7_105_116_101_114_000

func (r UserRepository) LockAdmins(ctx context.Context) error {
	return mapErr(r.conn(ctx).Exec("SELECT pg_advisory_xact_lock(?)", adminsLock).Error)
}

func (r UserRepository) AnyPassword(ctx context.Context) (bool, error) {
	var found bool
	err := r.conn(ctx).Raw("SELECT EXISTS (SELECT 1 FROM users WHERE password_hash <> '')").Scan(&found).Error
	return found, mapErr(err)
}

func (r UserRepository) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int64
	err := r.conn(ctx).Model(&entity.User{}).Where("profile = ? AND disabled_at IS NULL", string(access.Admin)).Count(&n).Error
	return int(n), mapErr(err)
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

func (r SessionRepository) Touch(ctx context.Context, id uint, at time.Time) error {
	return mapErr(r.conn(ctx).Model(&entity.AuthSession{}).Where("id = ?", id).Update("last_seen_at", at).Error)
}

func (r SessionRepository) Delete(ctx context.Context, id uint) error {
	return mapErr(r.conn(ctx).Delete(&entity.AuthSession{}, id).Error)
}

func (r SessionRepository) DeleteByUser(ctx context.Context, userID, keep uint) error {
	return mapErr(r.conn(ctx).Where("user_id = ? AND id <> ?", userID, keep).Delete(&entity.AuthSession{}).Error)
}

func (r SessionRepository) DeleteExpired(ctx context.Context, now, idleCutoff time.Time) (int64, error) {
	res := r.conn(ctx).Where("expires_at <= ? OR last_seen_at < ?", now, idleCutoff).Delete(&entity.AuthSession{})
	return res.RowsAffected, mapErr(res.Error)
}
