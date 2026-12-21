package port

import (
	"context"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// UserRepository stores the platform's local accounts.
type UserRepository interface {
	// Create stores u and sets its ID; errs.ErrConflict when the username is taken.
	Create(ctx context.Context, u *entity.User) error
	Get(ctx context.Context, id uint) (*entity.User, error)
	// GetByUsername finds an account by its (normalized) username; errs.ErrNotFound when none.
	GetByUsername(ctx context.Context, username string) (*entity.User, error)
	// List returns every account, by name.
	List(ctx context.Context) ([]entity.User, error)
	// Update saves u; errs.ErrConflict when its username is taken by another account.
	Update(ctx context.Context, u *entity.User) error
	// RecordFailure stores a wrong password: the count in a row and, once
	// locked, until when (nil otherwise).
	RecordFailure(ctx context.Context, id uint, failures int, lockedUntil *time.Time) error
	// RecordLogin clears the failures and the lock and notes the sign-in.
	RecordLogin(ctx context.Context, id uint, at time.Time) error
	// LockAdmins serializes, until the surrounding transaction ends, the
	// changes to who administers the platform: the first access, and an
	// administrator demoted or disabled (never the last one).
	LockAdmins(ctx context.Context) error
	// AnyPassword reports whether some account has a password: the first access is done.
	AnyPassword(ctx context.Context) (bool, error)
	// CountActiveAdmins counts the enabled administrators.
	CountActiveAdmins(ctx context.Context) (int, error)
}

// SessionRepository stores server-side sessions.
type SessionRepository interface {
	Create(ctx context.Context, s *entity.AuthSession) error
	GetByTokenHash(ctx context.Context, hash []byte) (*entity.AuthSession, error)
	Touch(ctx context.Context, id uint, at time.Time) error
	Delete(ctx context.Context, id uint) error
	// DeleteByUser ends the user's sessions except keep (0 ends them all).
	DeleteByUser(ctx context.Context, userID, keep uint) error
	// DeleteExpired removes sessions past their absolute expiry or idle since before idleCutoff.
	DeleteExpired(ctx context.Context, now, idleCutoff time.Time) (int64, error)
}

// PasswordHasher turns passwords into self-describing hashes and checks them.
type PasswordHasher interface {
	Hash(password string) (string, error)
	// Verify reports whether password matches encoded, in constant time; an
	// empty or malformed hash never matches.
	Verify(encoded, password string) bool
}
