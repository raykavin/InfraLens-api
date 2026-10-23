package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/raykavin/gobox/database/migrate"
	"github.com/raykavin/gobox/secure"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/oidc"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/oidc/oidctest"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/infra/database"
	"github.com/raykavin/infra-lens/internal/port"
)

type env struct {
	svc *Service
	idp *oidctest.Provider
	now *time.Time
	ctx context.Context
	db  *postgres.DB
}

// newEnv wires the service to a disposable PostgreSQL database
// (INFRALENS_TEST_DSN) and a controlled OIDC provider; skipped without a DSN.
func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("INFRALENS_TEST_DSN")
	if dsn == "" {
		t.Skip("INFRALENS_TEST_DSN not set; skipping PostgreSQL integration test")
	}
	_, file, _, _ := runtime.Caller(0)
	m, err := migrate.New(migrate.MigrateConfig{
		DSN:            dsn,
		Dialector:      "postgres",
		MigrationsPath: filepath.Join(filepath.Dir(file), "../../../migrations"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	gdb, err := database.Open(dsn, "postgres", "silent")
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec(`TRUNCATE users, auth_sessions, oidc_login_requests RESTART IDENTITY CASCADE`).Error; err != nil {
		t.Fatal(err)
	}
	db := postgres.New(gdb)
	idp := oidctest.New(t, "infra-lens", oidctest.User{
		Subject: "u-1",
		Name:    "Ana",
		Email:   "ana@example.test",
		Roles:   []string{"il-operator"},
	})
	ctx := context.Background()
	prov := oidc.New(oidc.Config{
		IssuerURL:             idp.URL,
		ClientID:              "infra-lens",
		ClientSecret:          "test-secret",
		RedirectURI:           "http://app.test/api/v1/auth/callback",
		Scopes:                []string{"openid", "profile", "email"},
		RolesClaim:            "roles",
		PostLogoutRedirectURI: "http://app.test/",
	})
	key := make([]byte, secure.KeySize)
	_, _ = rand.Read(key)
	enc, err := secure.NewAESGCMEncryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	e := &env{
		idp: idp,
		now: &now,
		ctx: ctx,
		db:  db,
	}
	e.svc = &Service{
		Users:    postgres.UserRepository{DB: db},
		Sessions: postgres.SessionRepository{DB: db},
		Logins:   postgres.LoginRequestRepository{DB: db},
		IdP:      prov,
		Enc:      enc,
		Tx:       db,
		Log:      nopLogger{},
		Now:      func() time.Time { return *e.now },
		Cfg: Config{
			Mapping:            access.Mapping{access.Viewer: {"il-viewer"}, access.Operator: {"il-operator"}, access.Admin: {"il-admin"}},
			IdleTimeout:        time.Hour,
			AbsoluteTimeout:    12 * time.Hour,
			RevalidateInterval: 5 * time.Minute,
			RevalidateGrace:    30 * time.Minute,
			LoginTTL:           10 * time.Minute,
		},
	}
	return e
}

func (e *env) advance(d time.Duration) { *e.now = e.now.Add(d) }

// login runs the whole flow and returns the session token and destination.
func (e *env) login(t *testing.T, returnTo string) (string, string) {
	t.Helper()
	authURL, browser, err := e.svc.StartLogin(e.ctx, returnTo)
	if err != nil {
		t.Fatal(err)
	}
	code, state, err := e.idp.Approve(authURL)
	if err != nil {
		t.Fatal(err)
	}
	tok, dest, _, err := e.svc.CompleteLogin(e.ctx, state, code, browser, "test-agent")
	if err != nil {
		t.Fatal(err)
	}
	return tok, dest
}

func TestLogin_SessionWithMappedPermissions(t *testing.T) {
	e := newEnv(t)
	authURL, _, err := e.svc.StartLogin(e.ctx, "/servers?tab=x")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	if q := u.Query(); q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
		t.Fatalf("authorization request lacks nonce/PKCE/state: %s", authURL)
	}
	tok, dest := e.login(t, "/servers?tab=x")
	if dest != "/servers?tab=x" {
		t.Fatalf("return_to %q", dest)
	}
	p, err := e.svc.Resolve(e.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Ana" || !slices.Equal(p.Profiles, []access.Profile{access.Operator}) ||
		!slices.Contains(p.Permissions, access.ServersWrite) || slices.Contains(p.Permissions, access.CredentialsWrite) {
		t.Fatalf("principal %+v", p)
	}
}

func TestLogin_RejectsReplayForeignBrowserAndNonce(t *testing.T) {
	e := newEnv(t)
	authURL, browser, _ := e.svc.StartLogin(e.ctx, "/")
	code, state, _ := e.idp.Approve(authURL)
	if _, _, _, err := e.svc.CompleteLogin(e.ctx, state, code, "other-browser", ""); !errors.Is(err, ErrLoginInvalid) {
		t.Fatalf("foreign browser: %v", err)
	}
	// The request was consumed by the failed attempt: single use.
	if _, _, _, err := e.svc.CompleteLogin(e.ctx, state, code, browser, ""); !errors.Is(err, ErrLoginInvalid) {
		t.Fatalf("replayed state: %v", err)
	}

	authURL, browser, _ = e.svc.StartLogin(e.ctx, "/")
	code, state, _ = e.idp.Approve(authURL)
	e.idp.OverrideNonce("attacker-nonce")
	if _, _, _, err := e.svc.CompleteLogin(e.ctx, state, code, browser, ""); !errors.Is(err, ErrLoginInvalid) {
		t.Fatalf("nonce mismatch: %v", err)
	}

	e.idp.OverrideNonce("")
	authURL, browser, _ = e.svc.StartLogin(e.ctx, "/")
	code, state, _ = e.idp.Approve(authURL)
	e.advance(11 * time.Minute)
	if _, _, _, err := e.svc.CompleteLogin(e.ctx, state, code, browser, ""); !errors.Is(err, ErrLoginInvalid) {
		t.Fatalf("expired login request: %v", err)
	}
}

func TestLogin_DeniesUnrecognizedRoles(t *testing.T) {
	e := newEnv(t)
	e.idp.SetRoles("offline_access", "IL-OPERATOR")
	authURL, browser, _ := e.svc.StartLogin(e.ctx, "/")
	code, state, _ := e.idp.Approve(authURL)
	if _, _, _, err := e.svc.CompleteLogin(e.ctx, state, code, browser, ""); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("no recognized role: %v", err)
	}
	if users, _ := (postgres.UserRepository{DB: e.db}).List(e.ctx); len(users) != 0 {
		t.Fatalf("user without access was recorded: %+v", users)
	}
}

func TestSession_IdleExpiryAndUnknownToken(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.login(t, "/")
	e.advance(61 * time.Minute)
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("idle session: %v", err)
	}
	if _, err := e.svc.Resolve(e.ctx, "not-a-session"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown token: %v", err)
	}
}

func TestSession_RevalidationAppliesSSOChanges(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.login(t, "/")

	e.idp.SetRoles("il-viewer")
	e.advance(6 * time.Minute)
	p, err := e.svc.Resolve(e.ctx, tok)
	if err != nil || slices.Contains(p.Permissions, access.ServersWrite) || !slices.Contains(p.Permissions, access.ServersRead) {
		t.Fatalf("downgrade not applied: %v %+v", err, p)
	}

	// Provider outage: kept within the grace period, ended beyond it.
	e.idp.FailRefresh(http.StatusServiceUnavailable)
	e.advance(6 * time.Minute)
	if _, err := e.svc.Resolve(e.ctx, tok); err != nil {
		t.Fatalf("transient failure ended the session: %v", err)
	}
	e.advance(30 * time.Minute)
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("outage beyond grace: %v", err)
	}
}

// goneClient ends the request right after the provider answered a refresh,
// as when the browser changes page while its session is being revalidated.
type goneClient struct {
	port.IdentityProvider
	cancel context.CancelFunc
}

func (g goneClient) Refresh(ctx context.Context, refreshToken string) (*port.Identity, error) {
	id, err := g.IdentityProvider.Refresh(ctx, refreshToken)
	g.cancel()
	return id, err
}

func TestSession_RevalidationSurvivesTheClientGoingAway(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.login(t, "/")
	idp := e.svc.IdP
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	e.svc.IdP = goneClient{
		IdentityProvider: idp,
		cancel:           cancel,
	}
	e.advance(6 * time.Minute)
	_, _ = e.svc.Resolve(ctx, tok) // nobody reads this answer: the client is gone

	// The provider rotated the refresh token in that request; the new one must have been kept.
	e.svc.IdP = idp
	e.advance(6 * time.Minute)
	if _, err := e.svc.Resolve(e.ctx, tok); err != nil {
		t.Fatalf("session ended after its client left during a revalidation: %v", err)
	}
}

func TestSession_RevokedGrantAndRemovedRolesEndSession(t *testing.T) {
	e := newEnv(t)
	revoked, _ := e.login(t, "/")
	e.idp.RevokeRefresh()
	e.advance(6 * time.Minute)
	if _, err := e.svc.Resolve(e.ctx, revoked); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked grant: %v", err)
	}

	tok, _ := e.login(t, "/")
	e.idp.SetRoles()
	e.advance(6 * time.Minute)
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("roles removed: %v", err)
	}
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session must be gone after losing access: %v", err)
	}
}

func TestLogout_EndsSessionWithProviderLogoutURL(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.login(t, "/")
	logoutURL, err := e.svc.Logout(e.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(logoutURL)
	if u.Path != "/logout" || u.Query().Get("id_token_hint") == "" || u.Query().Get("post_logout_redirect_uri") != "http://app.test/" {
		t.Fatalf("logout url %q", logoutURL)
	}
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session survived logout: %v", err)
	}
}

// Without SSO every visitor is the default administrator: one user, admin
// access, no provider to revalidate with, and signing out ends the session.
func TestDefaultSession_WithoutSSOIsTheDefaultAdministrator(t *testing.T) {
	e := newEnv(t)
	e.svc.IdP, e.svc.Cfg.Mapping = nil, DefaultMapping()
	tok, _, err := e.svc.OpenDefault(e.ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.svc.Resolve(e.ctx, tok)
	if err != nil || p.Name != "Administrador padrão" || !slices.Equal(p.Profiles, []access.Profile{access.Admin}) {
		t.Fatalf("resolve: %v %+v", err, p)
	}
	other, _, err := e.svc.OpenDefault(e.ctx, "another browser")
	if err != nil {
		t.Fatal(err)
	}
	if p2, err := e.svc.Resolve(e.ctx, other); err != nil || p2.UserID != p.UserID {
		t.Fatalf("another visitor is the same user: %v %+v", err, p2)
	}
	e.advance(10 * time.Minute) // past the revalidation interval
	if _, err := e.svc.Resolve(e.ctx, tok); err != nil {
		t.Fatalf("after the revalidation interval: %v", err)
	}
	if logoutURL, err := e.svc.Logout(e.ctx, tok); err != nil || logoutURL != "" {
		t.Fatalf("logout: %q %v", logoutURL, err)
	}
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session survived logout: %v", err)
	}
}

// Once an SSO is configured, sessions of the default administrator are
// denied and no new one opens.
func TestDefaultSession_DeniedOnceSSOIsConfigured(t *testing.T) {
	e := newEnv(t)
	idp, mapping := e.svc.IdP, e.svc.Cfg.Mapping
	e.svc.IdP, e.svc.Cfg.Mapping = nil, DefaultMapping()
	tok, _, err := e.svc.OpenDefault(e.ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	e.svc.IdP, e.svc.Cfg.Mapping = idp, mapping
	if _, err := e.svc.Resolve(e.ctx, tok); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("default session with SSO: %v", err)
	}
	if _, _, err := e.svc.OpenDefault(e.ctx, "agent"); err == nil {
		t.Fatal("opened a default session with SSO configured")
	}
}

func TestSafeReturnTo(t *testing.T) {
	for in, want := range map[string]string{
		"/servers/1?tab=metrics": "/servers/1?tab=metrics",
		"":                       "/",
		"https://evil.test/":     "/",
		"//evil.test/":           "/",
		"/\\evil.test":           "/",
		"/api/v1/auth/logout":    "/",
		"servers":                "/",
		"/x\r\nSet-Cookie: a":    "/",
		"/ok?next=https://x":     "/",
	} {
		if got := SafeReturnTo(in); got != want {
			t.Errorf("SafeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
}
