package port

import (
	"context"
	"errors"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// ErrGrantRejected means the identity provider refused a refresh token
// (revoked, expired, user disabled): a permanent failure that ends the session.
var ErrGrantRejected = errors.New("identity provider rejected the grant")

// TokenSet is what the identity provider returned; it stays in the backend.
type TokenSet struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	IDToken      string    `json:"id_token"`
	Expiry       time.Time `json:"expiry"`
}

// Identity is a verified ID token (signature, issuer, audience, expiry and,
// at login, nonce) plus the tokens it came with.
type Identity struct {
	Issuer   string
	Subject  string
	Name     string
	Email    string
	Username string
	// Nonce from the ID token; the caller compares it with the request's.
	Nonce string
	// Roles from the configured claim; nil when a refresh returned no ID token.
	Roles      []string
	HasIDToken bool
	Tokens     TokenSet
}

// IdentityProvider is the OIDC provider seen by the login use case.
type IdentityProvider interface {
	// AuthURL is the authorization endpoint URL with state, PKCE challenge and nonce.
	AuthURL(ctx context.Context, state, verifier, nonce string) (string, error)
	Exchange(ctx context.Context, code, verifier string) (*Identity, error)
	// Refresh returns ErrGrantRejected (wrapped) when the grant is no longer valid.
	Refresh(ctx context.Context, refreshToken string) (*Identity, error)
	// EndSessionURL is the provider logout URL, or "" when unsupported.
	EndSessionURL(ctx context.Context, idToken string) string
}

// UserRepository stores users known after an SSO login.
type UserRepository interface {
	// Upsert creates or updates the user identified by issuer and subject and sets u.ID.
	Upsert(ctx context.Context, u *entity.User) error
	Get(ctx context.Context, id uint) (*entity.User, error)
	UpdateRoles(ctx context.Context, id uint, roles []string, at time.Time) error
	List(ctx context.Context) ([]entity.User, error)
}

// SessionRepository stores BFF sessions.
type SessionRepository interface {
	Create(ctx context.Context, s *entity.AuthSession) error
	GetByTokenHash(ctx context.Context, hash []byte) (*entity.AuthSession, error)
	// GetForUpdate locks the row until the surrounding transaction ends.
	GetForUpdate(ctx context.Context, id uint) (*entity.AuthSession, error)
	Update(ctx context.Context, s *entity.AuthSession) error
	Touch(ctx context.Context, id uint, at time.Time) error
	Delete(ctx context.Context, id uint) error
	DeleteByUser(ctx context.Context, userID uint) error
	// DeleteExpired removes sessions past their absolute expiry or idle since before idleCutoff.
	DeleteExpired(ctx context.Context, now, idleCutoff time.Time) (int64, error)
}

// LoginRequestRepository stores pending Authorization Code requests.
type LoginRequestRepository interface {
	Create(ctx context.Context, r *entity.LoginRequest) error
	// Take deletes and returns the request (single use); errs.ErrNotFound when absent.
	Take(ctx context.Context, stateHash []byte) (*entity.LoginRequest, error)
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
}
