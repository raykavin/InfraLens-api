package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

// mem is an in-memory account and session store (hand-written doubles of
// port.UserRepository and port.SessionRepository).
type mem struct {
	mu       sync.Mutex
	users    map[uint]*entity.User
	sessions map[string]*entity.AuthSession
	next     uint
}

type users struct{ *mem }
type sessions struct{ *mem }

func (m users) Create(_ context.Context, u *entity.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.users {
		if x.Username == u.Username {
			return errs.ErrConflict
		}
	}
	m.next++
	u.ID = m.next
	cp := *u
	m.users[u.ID] = &cp
	return nil
}

func (m users) Get(_ context.Context, id uint) (*entity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		cp := *u
		return &cp, nil
	}
	return nil, errs.ErrNotFound
}

func (m users) GetByUsername(_ context.Context, name string) (*entity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == name {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errs.ErrNotFound
}

func (m users) List(context.Context) ([]entity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []entity.User
	for _, u := range m.users {
		out = append(out, *u)
	}
	return out, nil
}

func (m users) Update(_ context.Context, u *entity.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.users {
		if x.ID != u.ID && x.Username == u.Username {
			return errs.ErrConflict
		}
	}
	cp := *u
	m.users[u.ID] = &cp
	return nil
}

func (m users) RecordFailure(_ context.Context, id uint, failures int, until *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[id].FailedLogins, m.users[id].LockedUntil = failures, until
	return nil
}

func (m users) RecordLogin(_ context.Context, id uint, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[id].FailedLogins, m.users[id].LockedUntil, m.users[id].LastLoginAt = 0, nil, &at
	return nil
}

func (users) LockAdmins(context.Context) error { return nil }

func (m users) AnyPassword(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.PasswordHash != "" {
			return true, nil
		}
	}
	return false, nil
}

func (users) CountActiveAdmins(context.Context) (int, error) { return 1, nil }

func (m sessions) Create(_ context.Context, s *entity.AuthSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	s.ID = m.next
	cp := *s
	m.sessions[string(s.TokenHash)] = &cp
	return nil
}

func (m sessions) GetByTokenHash(_ context.Context, h []byte) (*entity.AuthSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[string(h)]; ok {
		cp := *s
		return &cp, nil
	}
	return nil, errs.ErrNotFound
}

func (m sessions) Touch(_ context.Context, id uint, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.ID == id {
			s.LastSeenAt = at
		}
	}
	return nil
}

func (m sessions) Delete(_ context.Context, id uint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.sessions {
		if s.ID == id {
			delete(m.sessions, k)
		}
	}
	return nil
}

func (m sessions) DeleteByUser(_ context.Context, userID, keep uint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.sessions {
		if s.UserID == userID && s.ID != keep {
			delete(m.sessions, k)
		}
	}
	return nil
}

func (m sessions) DeleteExpired(_ context.Context, now, idle time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, s := range m.sessions {
		if !now.Before(s.ExpiresAt) || s.LastSeenAt.Before(idle) {
			delete(m.sessions, k)
			n++
		}
	}
	return n, nil
}

// hasher counts verifications: an unknown username must cost one too.
type hasher struct {
	mu       sync.Mutex
	verifies int
}

func (h *hasher) Hash(p string) (string, error) { return "h:" + p, nil }
func (h *hasher) Verify(encoded, p string) bool {
	h.mu.Lock()
	h.verifies++
	h.mu.Unlock()
	return encoded != "" && subtle.ConstantTimeCompare([]byte(encoded), []byte("h:"+p)) == 1
}

type tx struct{}

func (tx) RunInTransaction(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type auditRepo struct{ port.AuditRepository }

func (auditRepo) Insert(context.Context, *entity.AuditEvent) error { return nil }

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func ptr[T any](v T) *T              { return &v }
func newMem() *mem {
	return &mem{users: map[uint]*entity.User{}, sessions: map[string]*entity.AuthSession{}}
}
func (m *mem) add(u entity.User) *mem { m.next++; u.ID = m.next; m.users[u.ID] = &u; return m }

func newService(m *mem, c *clock) (*Service, *hasher) {
	h := &hasher{}
	return &Service{
		Users: users{m}, Sessions: sessions{m}, Hasher: h, Tx: tx{},
		Audit: &audit.Recorder{Repo: auditRepo{}, Log: nopLogger{}, Now: c.now}, Log: nopLogger{}, Now: c.now,
		Cfg: Config{IdleTimeout: time.Hour, AbsoluteTimeout: 8 * time.Hour, MaxFailures: 3, LockDuration: 10 * time.Minute},
	}, h
}

func TestLogin_OpensASessionWithTheProfilesPermissions(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	m := newMem().add(entity.User{Username: "ana", Name: "Ana", Profile: "operator", PasswordHash: "h:senha longa da ana"})
	s, _ := newService(m, c)
	sess, err := s.Login(context.Background(), " ANA ", "senha longa da ana", "test")
	if err != nil {
		t.Fatal(err)
	}
	// The cookie's lifetime comes from the service's clock, never the wall clock.
	if !sess.ExpiresAt.Equal(c.t.Add(8*time.Hour)) || sess.TTL != 8*time.Hour {
		t.Fatalf("expiry %v, ttl %v", sess.ExpiresAt, sess.TTL)
	}
	p, err := s.Resolve(context.Background(), sess.Token)
	if err != nil || p.Username != "ana" || p.Profile != "operator" || len(p.Permissions) == 0 {
		t.Fatalf("principal %+v %v", p, err)
	}
	if m.users[1].LastLoginAt == nil {
		t.Fatal("sign-in not noted")
	}
}

func TestLogin_UnknownUsersCostAVerificationToo(t *testing.T) {
	c := &clock{t: time.Now()}
	s, h := newService(newMem(), c)
	if _, err := s.Login(context.Background(), "nobody", "whatever password", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err %v", err)
	}
	if h.verifies != 1 {
		t.Fatalf("%d verifications for an unknown user", h.verifies)
	}
}

func TestLogin_WrongPasswordsLockTheAccountThenItOpensAgain(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	m := newMem().add(entity.User{Username: "ana", Profile: "viewer", PasswordHash: "h:senha longa da ana"})
	s, _ := newService(m, c)
	ctx := context.Background()
	for range 3 {
		if _, err := s.Login(ctx, "ana", "errada errada", ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if m.users[1].LockedUntil == nil || m.users[1].FailedLogins != 0 {
		t.Fatalf("not locked: %+v", m.users[1])
	}
	if _, err := s.Login(ctx, "ana", "senha longa da ana", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("the right password during the lock: %v", err)
	}
	c.add(11 * time.Minute)
	if _, err := s.Login(ctx, "ana", "senha longa da ana", ""); err != nil {
		t.Fatalf("after the lock: %v", err)
	}
	if m.users[1].LockedUntil != nil || m.users[1].FailedLogins != 0 {
		t.Fatal("a sign-in clears the lock")
	}
}

func TestLogin_DisabledOrPasswordlessAccounts(t *testing.T) {
	c := &clock{t: time.Now()}
	m := newMem().
		add(entity.User{Username: "off", Profile: "viewer", PasswordHash: "h:senha longa off", DisabledAt: ptr(time.Now())}).
		add(entity.User{Username: "admin", Profile: "admin"})
	s, _ := newService(m, c)
	if _, err := s.Login(context.Background(), "off", "senha longa off", ""); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := s.Login(context.Background(), "admin", "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("an account without a password never signs in: %v", err)
	}
}

func TestResolve_SessionsEndWhenIdleExpiredOrDisabled(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	m := newMem().add(entity.User{Username: "ana", Profile: "viewer", PasswordHash: "h:senha longa da ana"})
	s, _ := newService(m, c)
	ctx := context.Background()
	open := func() string {
		sess, err := s.Login(ctx, "ana", "senha longa da ana", "")
		if err != nil {
			t.Fatal(err)
		}
		return sess.Token
	}

	tok := open()
	c.add(61 * time.Minute)
	if _, err := s.Resolve(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("idle: %v", err)
	}

	tok = open()
	for range 9 { // active every 59 min: never idle, but past the 8 h absolute limit
		c.add(59 * time.Minute)
		_, _ = s.Resolve(ctx, tok)
	}
	if _, err := s.Resolve(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired: %v", err)
	}

	tok = open()
	m.users[1].DisabledAt = ptr(c.t)
	if _, err := s.Resolve(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("disabled: %v", err)
	}
	if len(m.sessions) != 0 {
		t.Fatalf("%d sessions left", len(m.sessions))
	}
}

func TestSetup_TheFirstAccessKeepsTheBuiltInAdministrator(t *testing.T) {
	c := &clock{t: time.Now()}
	m := newMem().
		add(entity.User{Username: "admin", Name: "Administrador padrão", Profile: "admin"}).
		add(entity.User{Username: "sso.user", Profile: "viewer", DisabledAt: ptr(time.Now())})
	s, _ := newService(m, c)
	ctx := context.Background()
	if req, _ := s.SetupRequired(ctx); !req {
		t.Fatal("setup not pending")
	}
	if _, err := s.Setup(ctx, SetupInput{Username: "sso.user", Password: "uma senha bem longa"}, ""); err == nil {
		t.Fatal("a taken username accepted")
	}
	sess, err := s.Setup(ctx, SetupInput{Username: "Chefe", Name: "Chefe", Password: "uma senha bem longa"}, "")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := s.Resolve(ctx, sess.Token)
	if p == nil || p.UserID != 1 || p.Username != "chefe" || p.Profile != "admin" {
		t.Fatalf("principal %+v", p)
	}
	if _, err := s.Setup(ctx, SetupInput{Username: "outro", Password: "uma senha bem longa"}, ""); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup: %v", err)
	}
}

func TestChangePassword_ChecksTheCurrentOneAndKeepsOnlyThisSession(t *testing.T) {
	c := &clock{t: time.Now()}
	m := newMem().add(entity.User{Username: "ana", Profile: "viewer", PasswordHash: "h:senha longa da ana"})
	s, _ := newService(m, c)
	ctx := context.Background()
	a, _ := s.Login(ctx, "ana", "senha longa da ana", "")
	b, _ := s.Login(ctx, "ana", "senha longa da ana", "")
	p, _ := s.Resolve(ctx, a.Token)
	var verr *errs.ValidationError
	if err := s.ChangePassword(ctx, p, "errada", "nova senha comprida"); !errors.As(err, &verr) {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := s.ChangePassword(ctx, p, "senha longa da ana", "ana"); !errors.As(err, &verr) {
		t.Fatalf("a bad new password: %v", err)
	}
	if err := s.ChangePassword(ctx, p, "senha longa da ana", "nova senha comprida"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(ctx, a.Token); err != nil {
		t.Fatalf("this session: %v", err)
	}
	if _, err := s.Resolve(ctx, b.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("the other session: %v", err)
	}
}

func TestCleanup_RemovesExpiredAndIdleSessions(t *testing.T) {
	c := &clock{t: time.Now()}
	m := newMem().add(entity.User{Username: "ana", Profile: "viewer", PasswordHash: "h:senha longa da ana"})
	s, _ := newService(m, c)
	_, _ = s.Login(context.Background(), "ana", "senha longa da ana", "")
	c.add(2 * time.Hour)
	if err := s.Cleanup(context.Background()); err != nil || len(m.sessions) != 0 {
		t.Fatalf("%v, %d left", err, len(m.sessions))
	}
}
