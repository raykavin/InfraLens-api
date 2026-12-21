package presentation

import (
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/dto"
)

// User maps an account for administrators: never its password hash.
func User(u entity.User, now time.Time) dto.User {
	locked := u.LockedUntil != nil && now.Before(*u.LockedUntil)
	out := dto.User{
		ID:                u.ID,
		Username:          u.Username,
		Name:              u.Name,
		Email:             u.Email,
		Profile:           u.Profile,
		Disabled:          u.Disabled(),
		Locked:            locked,
		HasPassword:       u.PasswordHash != "",
		PasswordChangedAt: u.PasswordChangedAt,
		LastLoginAt:       u.LastLoginAt,
		CreatedAt:         u.CreatedAt,
	}
	if locked {
		out.LockedUntil = u.LockedUntil
	}
	return out
}
