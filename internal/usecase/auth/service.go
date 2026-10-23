package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

var (
	// ErrLoginInvalid: unknown, reused, expired or foreign login request, or a failed exchange/nonce check.
	ErrLoginInvalid = errors.New("login request invalid or expired")
	// ErrNoAccess: the user has no SSO role the platform recognizes.
	ErrNoAccess = errors.New("no recognized role")
	// ErrUnauthenticated: no valid session.
	ErrUnauthenticated = errors.New("no valid session")
)

// The default administrator is who every visitor is when no SSO is
// configured. Its role is in no SSO mapping, so once an SSO is set up its
// sessions are denied like any user without a recognized role.
const (
	DefaultAdminRole = "infra-lens:default-admin"
	defaultIssuer    = "infra-lens:local"
)

// DefaultMapping is the role mapping without SSO: the default
// administrator's role and nothing else.
func DefaultMapping() access.Mapping { return access.Mapping{access.Admin: {DefaultAdminRole}} }

// Config of the session policy.
type Config struct {
	Mapping access.Mapping
	// IdleTimeout ends a session without requests; AbsoluteTimeout caps its life.
	IdleTimeout, AbsoluteTimeout time.Duration
	// RevalidateInterval is how often roles and account status are checked
	// with the provider (refresh grant); RevalidateGrace is how long a
	// session survives provider outages beyond that before it ends.
	RevalidateInterval, RevalidateGrace time.Duration
	// LoginTTL is how long a started login may take.
	LoginTTL time.Duration
}

// Principal is the authenticated user of a request and their effective access.
type Principal struct {
	UserID, SessionID uint
	Subject, Name     string
	Email, Username   string
	// Roles are the recognized SSO roles; Permissions derive from them.
	Roles       []string
	Profiles    []access.Profile
	Permissions []access.Permission
	ExpiresAt   time.Time
}

// Service runs logins and resolves sessions.
type Service struct {
	Users    port.UserRepository
	Sessions port.SessionRepository
	Logins   port.LoginRequestRepository
	IdP      port.IdentityProvider
	Enc      port.Encryptor
	Tx       port.TransactionRunner
	Log      port.Logger
	Now      func() time.Time
	Cfg      Config
}

// StartLogin creates a single-use login request and returns the provider
// URL and the browser binding token (to be set in an HttpOnly cookie).
func (s *Service) StartLogin(ctx context.Context, returnTo string) (authURL, browser string, err error) {
	state, verifier, nonce, browser := token(), token(), token(), token()
	authURL, err = s.IdP.AuthURL(ctx, state, verifier, nonce)
	if err != nil {
		return "", "", err
	}
	encVerifier, err := s.Enc.Encrypt([]byte(verifier))
	if err != nil {
		return "", "", fmt.Errorf("encrypt verifier: %w", err)
	}
	req := &entity.LoginRequest{
		StateHash:   hash(state),
		BrowserHash: hash(browser),
		NonceHash:   hash(nonce),
		Verifier:    encVerifier,
		ReturnTo:    SafeReturnTo(returnTo),
		ExpiresAt:   s.Now().Add(s.Cfg.LoginTTL),
	}
	if err := s.Logins.Create(ctx, req); err != nil {
		return "", "", err
	}
	return authURL, browser, nil
}

// CompleteLogin validates the callback, verifies the identity and opens a
// session. It returns the opaque session token, where to go next and the
// absolute expiry.
func (s *Service) CompleteLogin(ctx context.Context, state, code, browser, userAgent string) (string, string, time.Time, error) {
	req, err := s.Logins.Take(ctx, hash(state))
	if err != nil {
		if errors.Is(err, errs.ErrNotFound) {
			return "", "", time.Time{}, ErrLoginInvalid
		}
		return "", "", time.Time{}, err
	}
	now := s.Now()
	if now.After(req.ExpiresAt) || subtle.ConstantTimeCompare(req.BrowserHash, hash(browser)) != 1 {
		return "", "", time.Time{}, ErrLoginInvalid
	}
	verifier, err := s.Enc.Decrypt(req.Verifier)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("decrypt verifier: %w", err)
	}
	id, err := s.IdP.Exchange(ctx, code, string(verifier))
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("%w: %v", ErrLoginInvalid, err)
	}
	if subtle.ConstantTimeCompare(hash(id.Nonce), req.NonceHash) != 1 {
		return "", "", time.Time{}, fmt.Errorf("%w: nonce mismatch", ErrLoginInvalid)
	}
	if len(s.Cfg.Mapping.Profiles(id.Roles)) == 0 {
		return "", "", time.Time{}, ErrNoAccess
	}
	user := &entity.User{
		Issuer:         id.Issuer,
		Subject:        id.Subject,
		Name:           id.Name,
		Email:          id.Email,
		Username:       id.Username,
		Roles:          id.Roles,
		RolesCheckedAt: now,
		LastLoginAt:    now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	tok, expires, err := s.startSession(ctx, now, user, id.Tokens, userAgent)
	return tok, req.ReturnTo, expires, err
}

// SSO reports whether users sign in through an SSO; without one, every
// visitor is the default administrator (OpenDefault).
func (s *Service) SSO() bool { return s.IdP != nil }

// OpenDefault opens a session for the default administrator. Only without
// SSO: with one, sessions come from it alone.
func (s *Service) OpenDefault(ctx context.Context, userAgent string) (string, time.Time, error) {
	if s.SSO() {
		return "", time.Time{}, ErrUnauthenticated
	}
	now := s.Now()
	user := &entity.User{
		Issuer:         defaultIssuer,
		Subject:        "admin",
		Name:           "Administrador padrão",
		Username:       "admin",
		Roles:          entity.Roles{DefaultAdminRole},
		RolesCheckedAt: now,
		LastLoginAt:    now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	return s.startSession(ctx, now, user, port.TokenSet{}, userAgent) // no tokens: nothing to revalidate
}

// startSession saves the user and opens a session holding ts. It returns
// the opaque session token and the absolute expiry.
func (s *Service) startSession(ctx context.Context, now time.Time, user *entity.User, ts port.TokenSet, userAgent string) (string, time.Time, error) {
	if err := s.Users.Upsert(ctx, user); err != nil {
		return "", time.Time{}, err
	}
	sealed, err := s.seal(ts)
	if err != nil {
		return "", time.Time{}, err
	}
	expires := now.Add(s.Cfg.AbsoluteTimeout)
	if ts.RefreshToken == "" && !ts.Expiry.IsZero() && ts.Expiry.Before(expires) {
		expires = ts.Expiry // nothing to revalidate with: the session ends with the access token
	}
	tok := token()
	sess := &entity.AuthSession{
		TokenHash:     hash(tok),
		UserID:        user.ID,
		Tokens:        sealed,
		CreatedAt:     now,
		LastSeenAt:    now,
		RevalidatedAt: now,
		ExpiresAt:     expires,
		UserAgent:     truncate(userAgent, 200),
	}
	if err := s.Sessions.Create(ctx, sess); err != nil {
		return "", time.Time{}, err
	}
	return tok, expires, nil
}

// Resolve returns the principal of a session token, revalidating it with
// the provider when due. Expired, idle, revoked or role-less sessions end.
func (s *Service) Resolve(ctx context.Context, tok string) (*Principal, error) {
	if tok == "" {
		return nil, ErrUnauthenticated
	}
	sess, err := s.Sessions.GetByTokenHash(ctx, hash(tok))
	if err != nil {
		if errors.Is(err, errs.ErrNotFound) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	now := s.Now()
	if !now.Before(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > s.Cfg.IdleTimeout {
		s.end(ctx, sess.ID)
		return nil, ErrUnauthenticated
	}
	if now.Sub(sess.RevalidatedAt) >= s.Cfg.RevalidateInterval {
		if sess, err = s.revalidate(ctx, sess.ID); err != nil {
			return nil, err
		}
	}
	if now.Sub(sess.LastSeenAt) > time.Minute {
		if err := s.Sessions.Touch(ctx, sess.ID, now); err != nil {
			s.Log.WithError(err).Warn("session touch failed")
		}
	}
	user, err := s.Users.Get(ctx, sess.UserID)
	if err != nil {
		return nil, err
	}
	profiles := s.Cfg.Mapping.Profiles(user.Roles)
	if len(profiles) == 0 {
		s.end(ctx, sess.ID)
		return nil, ErrNoAccess
	}
	return &Principal{
		UserID:      user.ID,
		SessionID:   sess.ID,
		Subject:     user.Subject,
		Name:        user.DisplayName(),
		Email:       user.Email,
		Username:    user.Username,
		Roles:       s.Cfg.Mapping.Recognized(user.Roles),
		Profiles:    profiles,
		Permissions: access.Effective(profiles),
		ExpiresAt:   sess.ExpiresAt,
	}, nil
}

// revalidateTimeout bounds a revalidation once it no longer follows its
// request; longer than the provider's own request timeout (30 s).
const revalidateTimeout = 45 * time.Second

// revalidate refreshes the session's grant under a row lock, so concurrent
// requests don't spend the same (rotating) refresh token twice.
func (s *Service) revalidate(ctx context.Context, id uint) (*entity.AuthSession, error) {
	// Detached from the request: a client that goes away mid-refresh (a page
	// change, a closed event stream) must not lose the provider's answer or
	// roll back its save, or the rotated refresh token is gone and the next
	// revalidation ends the session.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revalidateTimeout)
	defer cancel()
	var out *entity.AuthSession
	var end error
	err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		sess, err := s.Sessions.GetForUpdate(ctx, id)
		if err != nil {
			if errors.Is(err, errs.ErrNotFound) {
				end = ErrUnauthenticated
				return nil
			}
			return err
		}
		now := s.Now()
		if now.Sub(sess.RevalidatedAt) < s.Cfg.RevalidateInterval {
			out = sess // another request just did it
			return nil
		}
		ts, err := s.open(sess.Tokens)
		if err != nil {
			return err
		}
		// Nothing to revalidate with, or no SSO any more (a session from before
		// it was removed): the session runs until it expires.
		if ts.RefreshToken == "" || !s.SSO() {
			out = sess
			return nil
		}
		ident, err := s.IdP.Refresh(ctx, ts.RefreshToken)
		switch {
		case errors.Is(err, port.ErrGrantRejected):
			s.Log.WithField("session_id", sess.ID).Info("session ended: provider rejected the refresh grant")
			end = ErrUnauthenticated
			return s.Sessions.Delete(ctx, sess.ID)
		case err != nil:
			if sess.RevalidateFailedAt == nil {
				sess.RevalidateFailedAt = &now
			}
			if now.Sub(sess.RevalidatedAt) > s.Cfg.RevalidateInterval+s.Cfg.RevalidateGrace {
				s.Log.WithError(err).WithField("session_id", sess.ID).Warn("session ended: provider unreachable beyond the grace period")
				end = ErrUnauthenticated
				return s.Sessions.Delete(ctx, sess.ID)
			}
			s.Log.WithError(err).WithField("session_id", sess.ID).Warn("session revalidation failed; kept within the grace period")
			out = sess
			return s.Sessions.Update(ctx, sess)
		}
		if ident.HasIDToken {
			user, err := s.Users.Get(ctx, sess.UserID)
			if err != nil {
				return err
			}
			if ident.Subject != user.Subject {
				end = ErrUnauthenticated
				return s.Sessions.Delete(ctx, sess.ID)
			}
			if err := s.Users.UpdateRoles(ctx, sess.UserID, ident.Roles, now); err != nil {
				return err
			}
		} else {
			ident.Tokens.IDToken = ts.IDToken // kept as the logout hint
		}
		if sess.Tokens, err = s.seal(ident.Tokens); err != nil {
			return err
		}
		sess.RevalidatedAt, sess.RevalidateFailedAt = now, nil
		out = sess
		return s.Sessions.Update(ctx, sess)
	})
	if err != nil {
		return nil, err
	}
	if end != nil {
		return nil, end
	}
	return out, nil
}

// Logout ends the session and returns the provider logout URL ("" when the
// provider has none or there was no session).
func (s *Service) Logout(ctx context.Context, tok string) (string, error) {
	sess, err := s.Sessions.GetByTokenHash(ctx, hash(tok))
	if err != nil {
		if errors.Is(err, errs.ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	logoutURL := ""
	if ts, err := s.open(sess.Tokens); err == nil && s.SSO() {
		logoutURL = s.IdP.EndSessionURL(ctx, ts.IDToken)
	}
	return logoutURL, s.Sessions.Delete(ctx, sess.ID)
}

// Cleanup removes expired and idle sessions and stale login requests.
func (s *Service) Cleanup(ctx context.Context) error {
	now := s.Now()
	if _, err := s.Sessions.DeleteExpired(ctx, now, now.Add(-s.Cfg.IdleTimeout)); err != nil {
		return err
	}
	_, err := s.Logins.DeleteExpired(ctx, now)
	return err
}

func (s *Service) end(ctx context.Context, id uint) {
	if err := s.Sessions.Delete(ctx, id); err != nil {
		s.Log.WithError(err).Warn("ending session failed")
	}
}

func (s *Service) seal(ts port.TokenSet) ([]byte, error) {
	b, err := json.Marshal(ts)
	if err != nil {
		return nil, err
	}
	return s.Enc.Encrypt(b)
}

func (s *Service) open(b []byte) (port.TokenSet, error) {
	var ts port.TokenSet
	plain, err := s.Enc.Decrypt(b)
	if err != nil {
		return ts, fmt.Errorf("decrypt session tokens: %w", err)
	}
	return ts, json.Unmarshal(plain, &ts)
}

// SafeReturnTo keeps a post-login destination only if it is a path on this
// application: one leading slash, no scheme or authority, no backslash or
// control characters, and not the API itself. Anything else becomes "/".
func SafeReturnTo(p string) string {
	if p == "" || p[0] != '/' || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\x00\r\n\t") ||
		strings.Contains(p, "://") || strings.HasPrefix(p, "/api/") || len(p) > 512 {
		return "/"
	}
	return p
}

func token() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
