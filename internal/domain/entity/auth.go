package entity

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"
)

// Roles is a JSON list of SSO role names, kept verbatim (case-sensitive).
type Roles []string

func (r Roles) Value() (driver.Value, error) {
	if r == nil {
		r = Roles{}
	}
	b, err := json.Marshal([]string(r))
	return string(b), err
}

func (r *Roles) Scan(src any) error {
	var b []byte
	switch v := src.(type) {
	case []byte:
		b = v
	case string:
		b = []byte(v)
	case nil:
		*r = Roles{}
		return nil
	default:
		return fmt.Errorf("roles: unsupported type %T", src)
	}
	return json.Unmarshal(b, (*[]string)(r))
}

// User is a person known to the platform after an SSO login, identified by
// the OIDC issuer and subject. Name, e-mail and username are presentation
// attributes; access derives only from Roles (assigned in the SSO).
type User struct {
	ID             uint `gorm:"primaryKey"`
	Issuer         string
	Subject        string
	Name           string
	Email          string
	Username       string
	Roles          Roles `gorm:"type:jsonb"`
	RolesCheckedAt time.Time
	LastLoginAt    time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// DisplayName is the best human label for audit trails and recipient lists.
func (u User) DisplayName() string {
	for _, s := range []string{u.Name, u.Username, u.Email} {
		if s != "" {
			return s
		}
	}
	return u.Subject
}

// AuthSession is a BFF session. The browser holds only an opaque token;
// TokenHash is its SHA-256 and Tokens the IdP token set encrypted at rest.
type AuthSession struct {
	ID                 uint `gorm:"primaryKey"`
	TokenHash          []byte
	UserID             uint
	Tokens             []byte
	CreatedAt          time.Time
	LastSeenAt         time.Time
	RevalidatedAt      time.Time
	RevalidateFailedAt *time.Time
	ExpiresAt          time.Time
	UserAgent          string
}

func (AuthSession) TableName() string { return "auth_sessions" }

// LoginRequest is one pending Authorization Code request: single use, bound
// to the browser that started it, with the PKCE verifier encrypted.
type LoginRequest struct {
	StateHash   []byte `gorm:"primaryKey"`
	BrowserHash []byte
	NonceHash   []byte
	Verifier    []byte
	ReturnTo    string
	ExpiresAt   time.Time
}

func (LoginRequest) TableName() string { return "oidc_login_requests" }
