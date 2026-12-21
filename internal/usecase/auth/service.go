// Package auth signs users in with a local username and password and
// resolves their server-side sessions. Passwords exist only as argon2id
// hashes; the browser holds an opaque session token in an HttpOnly cookie.
// Permissions come from the user's profile (internal/domain/access), read
// at every request, so a profile change or a disabled account applies at
// once.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

var (
	// ErrInvalidCredentials: unknown username, wrong password or an account
	// locked after repeated wrong passwords; one answer for all, so nobody
	// learns which usernames exist.
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrDisabled: the password is right, but the account is disabled.
	ErrDisabled = errors.New("account disabled")
	// ErrUnauthenticated: no valid session.
	ErrUnauthenticated = errors.New("no valid session")
	// ErrSetupDone: the first access already created the administrator.
	ErrSetupDone = errors.New("first access already done")
)

// Config of the sign-in and session policy.
type Config struct {
	// IdleTimeout ends a session without requests; AbsoluteTimeout caps its life.
	IdleTimeout, AbsoluteTimeout time.Duration
	// MaxFailures wrong passwords in a row lock the account for LockDuration.
	MaxFailures  int
	LockDuration time.Duration
}

// Principal is the authenticated user of a request and their access.
type Principal struct {
	UserID, SessionID uint
	Username, Name    string
	Email             string
	Profile           access.Profile
	Permissions       []access.Permission
	ExpiresAt         time.Time
}

// Session is an opened session: the opaque token for the cookie, its
// absolute expiry and how long it lasts from now (measured on the service's
// clock, so the cookie and the stored session agree).
type Session struct {
	Token     string
	ExpiresAt time.Time
	TTL       time.Duration
}

// Service signs users in and resolves sessions.
type Service struct {
	Users    port.UserRepository
	Sessions port.SessionRepository
	Hasher   port.PasswordHasher
	Tx       port.TransactionRunner
	Audit    *audit.Recorder
	Log      port.Logger
	Now      func() time.Time
	Cfg      Config

	dummyOnce sync.Once
	dummy     string
}

// Login checks a username and password and opens a session. A wrong
// password counts towards the account's lock.
func (s *Service) Login(ctx context.Context, username, password, userAgent string) (*Session, error) {
	u, err := s.Users.GetByUsername(ctx, access.NormalizeUsername(username))
	if errors.Is(err, errs.ErrNotFound) {
		s.verifyDummy(password) // the same work as a known user: no timing tells them apart
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	now := s.Now()
	if u.PasswordHash == "" {
		s.verifyDummy(password)
		return nil, ErrInvalidCredentials
	}
	ok := s.Hasher.Verify(u.PasswordHash, password)
	if u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		return nil, ErrInvalidCredentials // even the right password waits for the lock to end
	}
	if !ok {
		s.fail(ctx, u, now)
		return nil, ErrInvalidCredentials
	}
	if u.Disabled() {
		return nil, ErrDisabled
	}
	if err := s.Users.RecordLogin(ctx, u.ID, now); err != nil {
		return nil, err
	}
	return s.open(ctx, now, u.ID, userAgent)
}

// fail counts a wrong password, locking the account at the limit.
func (s *Service) fail(ctx context.Context, u *entity.User, now time.Time) {
	failures := u.FailedLogins + 1
	var until *time.Time
	if failures >= s.Cfg.MaxFailures {
		t := now.Add(s.Cfg.LockDuration)
		until, failures = &t, 0
		s.Log.WithField("user_id", u.ID).Warn("account locked after repeated wrong passwords")
	}
	if err := s.Users.RecordFailure(ctx, u.ID, failures, until); err != nil {
		s.Log.WithError(err).Warn("recording a failed sign-in failed")
	}
}

// verifyDummy spends the time of a real verification.
func (s *Service) verifyDummy(password string) {
	s.dummyOnce.Do(func() {
		h, err := s.Hasher.Hash(token())
		if err == nil {
			s.dummy = h
		}
	})
	s.Hasher.Verify(s.dummy, password)
}

// SetupRequired reports whether the first access is still pending: no
// account has a password yet.
func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	done, err := s.Users.AnyPassword(ctx)
	return !done, err
}

// SetupInput is the administrator the first access creates.
type SetupInput struct {
	Username, Name, Password string
}

// Setup is the first access: whoever does it becomes the administrator,
// once. The built-in administrator kept from before local accounts (an
// administrator without a password) becomes this account, keeping its
// preferences, push devices and notification rules. It opens a session.
func (s *Service) Setup(ctx context.Context, in SetupInput, userAgent string) (*Session, error) {
	username := access.NormalizeUsername(in.Username)
	name := strings.TrimSpace(in.Name)
	v := &errs.ValidationError{}
	access.ValidateUsername(v, "username", username)
	access.ValidateName(v, "name", name)
	access.ValidatePassword(v, "password", in.Password, username)
	if err := v.OrNil(); err != nil {
		return nil, err
	}
	hash, err := s.Hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	var admin *entity.User
	err = s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := s.Users.LockAdmins(ctx); err != nil {
			return err
		}
		done, err := s.Users.AnyPassword(ctx)
		if err != nil {
			return err
		}
		if done {
			return ErrSetupDone
		}
		users, err := s.Users.List(ctx)
		if err != nil {
			return err
		}
		for i := range users {
			if users[i].Profile == string(access.Admin) && (admin == nil || users[i].ID < admin.ID) {
				admin = &users[i]
			}
		}
		if admin == nil {
			admin = &entity.User{CreatedAt: now}
		}
		admin.Username, admin.Name, admin.Profile = username, orUsername(name, username), string(access.Admin)
		admin.PasswordHash, admin.PasswordChangedAt, admin.DisabledAt = hash, &now, nil
		admin.FailedLogins, admin.LockedUntil, admin.LastLoginAt, admin.UpdatedAt = 0, nil, &now, now
		if admin.ID == 0 {
			return s.Users.Create(ctx, admin)
		}
		return s.Users.Update(ctx, admin)
	})
	if errors.Is(err, errs.ErrConflict) {
		v.Add("username", "is taken")
		err = v
	}
	var id *uint
	if admin != nil && admin.ID != 0 {
		id = &admin.ID
	}
	s.Audit.Record(ctx, "auth.setup", "user", id, username, err, "")
	if err != nil {
		return nil, err
	}
	return s.open(ctx, now, admin.ID, userAgent)
}

// open starts a session for the user.
func (s *Service) open(ctx context.Context, now time.Time, userID uint, userAgent string) (*Session, error) {
	tok := token()
	sess := &entity.AuthSession{
		TokenHash:  hash(tok),
		UserID:     userID,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(s.Cfg.AbsoluteTimeout),
		UserAgent:  truncate(userAgent, 200),
	}
	if err := s.Sessions.Create(ctx, sess); err != nil {
		return nil, err
	}
	return &Session{Token: tok, ExpiresAt: sess.ExpiresAt, TTL: s.Cfg.AbsoluteTimeout}, nil
}

// Resolve returns the principal of a session token. Expired or idle
// sessions, and the sessions of disabled accounts, end.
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
	user, err := s.Users.Get(ctx, sess.UserID)
	if err != nil {
		if errors.Is(err, errs.ErrNotFound) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	profile, ok := access.ParseProfile(user.Profile)
	if user.Disabled() || !ok {
		s.end(ctx, sess.ID)
		return nil, ErrUnauthenticated
	}
	if now.Sub(sess.LastSeenAt) > time.Minute {
		if err := s.Sessions.Touch(ctx, sess.ID, now); err != nil {
			s.Log.WithError(err).Warn("session touch failed")
		}
	}
	return &Principal{
		UserID:      user.ID,
		SessionID:   sess.ID,
		Username:    user.Username,
		Name:        user.DisplayName(),
		Email:       user.Email,
		Profile:     profile,
		Permissions: access.Effective([]access.Profile{profile}),
		ExpiresAt:   sess.ExpiresAt,
	}, nil
}

// Logout ends the session of the token, if any.
func (s *Service) Logout(ctx context.Context, tok string) error {
	if tok == "" {
		return nil
	}
	sess, err := s.Sessions.GetByTokenHash(ctx, hash(tok))
	if err != nil {
		if errors.Is(err, errs.ErrNotFound) {
			return nil
		}
		return err
	}
	return s.Sessions.Delete(ctx, sess.ID)
}

// ChangePassword replaces the signed-in user's password after checking
// the current one, and ends their other sessions.
func (s *Service) ChangePassword(ctx context.Context, p *Principal, current, next string) error {
	u, err := s.Users.Get(ctx, p.UserID)
	if err != nil {
		return err
	}
	v := &errs.ValidationError{}
	if !s.Hasher.Verify(u.PasswordHash, current) {
		v.Add("current_password", "is incorrect")
	}
	access.ValidatePassword(v, "new_password", next, u.Username)
	if next == current {
		v.Add("new_password", "must differ from the current password")
	}
	if err := v.OrNil(); err != nil {
		return err
	}
	h, err := s.Hasher.Hash(next)
	if err != nil {
		return err
	}
	now := s.Now()
	u.PasswordHash, u.PasswordChangedAt, u.UpdatedAt = h, &now, now
	err = s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := s.Users.Update(ctx, u); err != nil {
			return err
		}
		return s.Sessions.DeleteByUser(ctx, u.ID, p.SessionID)
	})
	s.Audit.Record(ctx, "auth.password.change", "user", &u.ID, u.Username, err, "")
	return err
}

// Cleanup removes expired and idle sessions.
func (s *Service) Cleanup(ctx context.Context) error {
	now := s.Now()
	_, err := s.Sessions.DeleteExpired(ctx, now, now.Add(-s.Cfg.IdleTimeout))
	return err
}

func (s *Service) end(ctx context.Context, id uint) {
	if err := s.Sessions.Delete(ctx, id); err != nil {
		s.Log.WithError(err).Warn("ending session failed")
	}
}

func orUsername(name, username string) string {
	if name == "" {
		return username
	}
	return name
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
