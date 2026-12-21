package entity

import "time"

// User is a local account: a username and a password (stored only as an
// argon2id hash) and the built-in profile that decides its permissions
// (internal/domain/access). Name and e-mail are presentation attributes.
type User struct {
	ID                uint `gorm:"primaryKey"`
	Username          string
	Name              string
	Email             string
	Profile           string
	PasswordHash      string `json:"-"`
	PasswordChangedAt *time.Time
	// DisabledAt set: the account can't sign in and receives no notifications.
	DisabledAt *time.Time
	// FailedLogins counts wrong passwords in a row; LockedUntil, once they
	// reach the limit, refuses sign-ins until then.
	FailedLogins int
	LockedUntil  *time.Time
	LastLoginAt  *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// DisplayName is the best human label for audit trails and recipient lists.
func (u User) DisplayName() string {
	for _, s := range []string{u.Name, u.Username, u.Email} {
		if s != "" {
			return s
		}
	}
	return "usuário"
}

// Disabled reports whether the account is disabled.
func (u User) Disabled() bool { return u.DisabledAt != nil }

// AuthSession is a server-side session. The browser holds only an opaque
// token in an HttpOnly cookie; TokenHash is its SHA-256.
type AuthSession struct {
	ID         uint `gorm:"primaryKey"`
	TokenHash  []byte
	UserID     uint
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	UserAgent  string
}

func (AuthSession) TableName() string { return "auth_sessions" }
