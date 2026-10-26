package http_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
)

const (
	sessionCookie   = "il_session"
	adminSession    = "admin-session"
	operatorSession = "operator-session"
	viewerSession   = "viewer-session"
)

// authStore is an in-memory user/session/login store and SSO provider: the
// real auth service runs on top of it, so the tests exercise the actual
// session resolution, role mapping and gobox middleware.
type authStore struct {
	mu       sync.Mutex
	users    map[uint]*entity.User
	sessions map[string]*entity.AuthSession
	logins   map[string]*entity.LoginRequest
	nonce    string
	next     uint
}

func key(b []byte) string { return string(b) }

func tokenHash(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

type userStore struct {
	port.UserRepository
	s *authStore
}

func (u userStore) Upsert(_ context.Context, usr *entity.User) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.s.next++
	usr.ID = u.s.next
	u.s.users[usr.ID] = usr
	return nil
}

func (u userStore) Get(_ context.Context, id uint) (*entity.User, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	if usr, ok := u.s.users[id]; ok {
		return usr, nil
	}
	return nil, errs.ErrNotFound
}

type sessionStore struct {
	port.SessionRepository
	s *authStore
}

func (r sessionStore) Create(_ context.Context, sess *entity.AuthSession) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	r.s.next++
	sess.ID = r.s.next
	r.s.sessions[key(sess.TokenHash)] = sess
	return nil
}

func (r sessionStore) GetByTokenHash(_ context.Context, h []byte) (*entity.AuthSession, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if sess, ok := r.s.sessions[key(h)]; ok {
		cp := *sess
		return &cp, nil
	}
	return nil, errs.ErrNotFound
}

func (r sessionStore) Touch(context.Context, uint, time.Time) error { return nil }

func (r sessionStore) Delete(_ context.Context, id uint) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for k, sess := range r.s.sessions {
		if sess.ID == id {
			delete(r.s.sessions, k)
		}
	}
	return nil
}

type loginStore struct {
	port.LoginRequestRepository
	s *authStore
}

func (l loginStore) Create(_ context.Context, req *entity.LoginRequest) error {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	l.s.logins[key(req.StateHash)] = req
	return nil
}

func (l loginStore) Take(_ context.Context, stateHash []byte) (*entity.LoginRequest, error) {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	req, ok := l.s.logins[key(stateHash)]
	if !ok {
		return nil, errs.ErrNotFound
	}
	delete(l.s.logins, key(stateHash))
	return req, nil
}

// fakeIdP approves "good-code" for a user with the viewer role.
type fakeIdP struct {
	port.IdentityProvider
	s *authStore
}

func (p fakeIdP) AuthURL(_ context.Context, state, _, nonce string) (string, error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	p.s.nonce = nonce
	return "https://sso.test/authorize?state=" + url.QueryEscape(state), nil
}

func (p fakeIdP) Exchange(_ context.Context, code, _ string) (*port.Identity, error) {
	if code != "good-code" {
		return nil, errors.New("invalid_grant")
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	return &port.Identity{
		Issuer:     "https://sso.test",
		Subject:    "u-new",
		Name:       "Nova",
		Nonce:      p.s.nonce,
		Roles:      []string{"il-viewer", "unrelated"},
		HasIDToken: true,
		Tokens: port.TokenSet{
			AccessToken:  "at",
			RefreshToken: "rt",
			IDToken:      "idt",
		},
	}, nil
}

func (fakeIdP) EndSessionURL(context.Context, string) string { return "https://sso.test/logout" }

// newAuth returns the auth service with one session per profile.
func newAuth() *authuc.Service {
	st := &authStore{
		users:    map[uint]*entity.User{},
		sessions: map[string]*entity.AuthSession{},
		logins:   map[string]*entity.LoginRequest{},
	}
	now := time.Now().UTC()
	sealed, _ := enc{}.Encrypt([]byte(`{"id_token":"idt"}`)) // the fake never fails
	for _, s := range []struct{ tok, role string }{
		{adminSession, "il-admin"}, {operatorSession, "il-operator"}, {viewerSession, "il-viewer"},
	} {
		st.next++
		st.users[st.next] = &entity.User{
			ID:      st.next,
			Issuer:  "https://sso.test",
			Subject: s.role,
			Name:    s.role,
			Roles:   entity.Roles{s.role},
		}
		st.sessions[key(tokenHash(s.tok))] = &entity.AuthSession{
			ID:            st.next,
			TokenHash:     tokenHash(s.tok),
			UserID:        st.next,
			Tokens:        sealed,
			CreatedAt:     now,
			LastSeenAt:    now,
			RevalidatedAt: now,
			ExpiresAt:     now.Add(time.Hour),
		}
	}
	return &authuc.Service{
		Users:    userStore{s: st},
		Sessions: sessionStore{s: st},
		Logins:   loginStore{s: st},
		IdP:      fakeIdP{s: st},
		Enc:      enc{},
		Tx:       txRunner{},
		Log:      nopLogger{},
		Now:      func() time.Time { return time.Now().UTC() },
		Cfg: authuc.Config{
			Mapping:            access.Mapping{access.Viewer: {"il-viewer"}, access.Operator: {"il-operator"}, access.Admin: {"il-admin"}},
			IdleTimeout:        time.Hour,
			AbsoluteTimeout:    12 * time.Hour,
			RevalidateInterval: time.Hour,
			LoginTTL:           10 * time.Minute,
		},
	}
}

func TestAuth_EveryRouteButLoginNeedsASession(t *testing.T) {
	r, _ := newRouter(t)
	public := map[string]bool{"/healthz": true, "/api/v1/auth/login": true, "/api/v1/auth/callback": true, "/api/v1/auth/logout": true}
	for _, rt := range r.Routes() {
		if public[rt.Path] {
			continue
		}
		path := strings.ReplaceAll(rt.Path, ":id", "1")
		for _, session := range []string{"", "not-a-session"} {
			if w, _ := doAs(t, r, session, rt.Method, path, "{}", true); w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s with session %q: %d, want 401", rt.Method, rt.Path, session, w.Code)
			}
		}
	}
}

func TestAuth_PermissionsFollowTheSSORole(t *testing.T) {
	r, _ := newRouter(t)
	privileged := []struct{ method, path, body string }{
		{"POST", "/api/v1/credentials/generate", `{"items":[{"name":"x"}]}`},
		{"DELETE", "/api/v1/credentials/1", ""},
		{"POST", "/api/v1/key-operations/install", `{}`},
		{"GET", "/api/v1/key-operations/1", ""},
		{"POST", "/api/v1/audit/search", `{}`},
	}
	for _, session := range []string{viewerSession, operatorSession} {
		for _, p := range privileged {
			if w, env := doAs(t, r, session, p.method, p.path, p.body, true); w.Code != http.StatusForbidden ||
				env.Errors[0].Code != "ERR_PERMISSION_DENIED" {
				t.Errorf("%s %s %s: %d %s", session, p.method, p.path, w.Code, w.Body)
			}
		}
	}
	for _, p := range []struct{ method, path string }{{"POST", "/api/v1/servers"}, {"PATCH", "/api/v1/servers/1/archive"},
		{"POST", "/api/v1/credentials/search"}, {"PATCH", "/api/v1/containers/1/policy"}} {
		if w, _ := doAs(t, r, viewerSession, p.method, p.path, `{}`, true); w.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d", p.method, p.path, w.Code)
		}
	}
	// The administrator passes authorization and reaches the handler (404: no such credential).
	if w, _ := doAs(t, r, adminSession, "DELETE", "/api/v1/credentials/1", "", true); w.Code != http.StatusNotFound {
		t.Errorf("admin delete: %d %s", w.Code, w.Body)
	}
}

// Without SSO the visitor is the default administrator from the first call:
// no login page, a real session cookie (a stale one is replaced) and admin
// access; the login route goes straight back to the application.
func TestAuth_WithoutSSOTheVisitorIsTheDefaultAdministrator(t *testing.T) {
	r, _ := newRouter(t, func(h *handler.Handlers) { h.Auth.IdP, h.Auth.Cfg.Mapping = nil, authuc.DefaultMapping() })
	sessionOf := func(w *httptest.ResponseRecorder) string {
		for _, ck := range w.Result().Cookies() {
			if ck.Name == sessionCookie && ck.HttpOnly {
				return ck.Value
			}
		}
		return ""
	}
	for _, stale := range []string{"", "not-a-session"} {
		w, env := doAs(t, r, stale, "GET", "/api/v1/auth/session", "", false)
		var s struct {
			User     struct{ Name string }
			Profiles []string
			SSO      bool
		}
		if err := json.Unmarshal(env.Data, &s); err != nil || w.Code != http.StatusOK {
			t.Fatalf("cookie %q: %d %s", stale, w.Code, w.Body)
		}
		if s.User.Name != "Administrador padrão" || !slices.Equal(s.Profiles, []string{"admin"}) || s.SSO {
			t.Fatalf("session %s", env.Data)
		}
		tok := sessionOf(w)
		if tok == "" || tok == stale {
			t.Fatalf("cookie %q: no new session cookie", stale)
		}
		if w, _ := doAs(t, r, tok, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusOK || sessionOf(w) != "" {
			t.Fatalf("the session was not kept: %d", w.Code)
		}
	}
	w, _ := doAs(t, r, "", "GET", "/api/v1/auth/login?redirect_uri=/servers", "", false)
	if w.Code != http.StatusFound || w.Header().Get("Location") != origin+"/servers" {
		t.Fatalf("login: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestAuth_SessionReturnsUserAndEffectivePermissions(t *testing.T) {
	r, _ := newRouter(t)
	w, env := doAs(t, r, operatorSession, "GET", "/api/v1/auth/session", "", false)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var s struct {
		User        struct{ Name, Subject string }
		Profiles    []string
		Permissions []string
		SSO         bool
	}
	if err := json.Unmarshal(env.Data, &s); err != nil {
		t.Fatal(err)
	}
	if s.User.Name != "il-operator" || s.User.Subject != "il-operator" || !slices.Equal(s.Profiles, []string{"operator"}) ||
		!slices.Contains(s.Permissions, "servers:write") || slices.Contains(s.Permissions, "credentials:write") || !s.SSO {
		t.Fatalf("session %s", env.Data)
	}
	if strings.Contains(w.Body.String(), "idt") {
		t.Fatal("provider token in the session response")
	}
}

func TestAuth_LogoutNeedsCSRFAndEndsTheSession(t *testing.T) {
	r, _ := newRouter(t)
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF token: %d", w.Code)
	}
	w, env := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", true)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), "https://sso.test/logout") {
		t.Fatalf("logout: %d %s", w.Code, w.Body)
	}
	if c := w.Header().Values("Set-Cookie"); !slices.ContainsFunc(c, func(v string) bool {
		return strings.HasPrefix(v, sessionCookie+"=;") && strings.Contains(v, "Max-Age=0")
	}) {
		t.Fatalf("session cookie not cleared: %q", c)
	}
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("session survived logout: %d", w.Code)
	}
	// Signing out again (expired session) still answers and clears the cookie.
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", true); w.Code != http.StatusOK {
		t.Fatalf("second logout: %d", w.Code)
	}
}

func TestAuth_LoginCallbackOpensAnHttpOnlySession(t *testing.T) {
	r, _ := newRouter(t)
	w, _ := doAs(t, r, "", "GET", "/api/v1/auth/login?redirect_uri="+url.QueryEscape("/servers?tab=docker"), "", false)
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || loc.Host != "sso.test" {
		t.Fatalf("login: %d %q", w.Code, w.Header().Get("Location"))
	}
	var binding *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "il_login" {
			binding = c
		}
	}
	if binding == nil || !binding.HttpOnly || binding.SameSite != http.SameSiteLaxMode || binding.Path != "/api/v1/auth" {
		t.Fatalf("login binding cookie %+v", binding)
	}

	callback := func(state, code string, withBinding bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/v1/auth/callback?state="+url.QueryEscape(state)+"&code="+code, nil)
		if withBinding {
			req.AddCookie(&http.Cookie{
				Name:  "il_login",
				Value: binding.Value,
			})
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	state := loc.Query().Get("state")
	if w := callback(state, "good-code", false); w.Header().Get("Location") != origin+"/login?erro=login" {
		t.Fatalf("callback from another browser: %q", w.Header().Get("Location"))
	}

	w, _ = doAs(t, r, "", "GET", "/api/v1/auth/login?redirect_uri="+url.QueryEscape("https://evil.test/"), "", false)
	loc, _ = url.Parse(w.Header().Get("Location"))
	for _, c := range w.Result().Cookies() {
		if c.Name == "il_login" {
			binding = c
		}
	}
	w = callback(loc.Query().Get("state"), "good-code", true)
	if w.Code != http.StatusFound || w.Header().Get("Location") != origin+"/" {
		t.Fatalf("callback: %d %q (external return_to must fall back to the app)", w.Code, w.Header().Get("Location"))
	}
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			session = c
		}
	}
	if session == nil || session.Value == "" || !session.HttpOnly || session.SameSite != http.SameSiteStrictMode || session.MaxAge <= 0 {
		t.Fatalf("session cookie %+v", session)
	}
	if strings.Contains(w.Header().Get("Location"), session.Value) {
		t.Fatal("session token in the redirect URL")
	}
	if w, env := doAs(t, r, session.Value, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusOK ||
		!strings.Contains(string(env.Data), `"viewer"`) || strings.Contains(string(env.Data), "unrelated") {
		t.Fatalf("new session: %d %s", w.Code, w.Body)
	}
	if w := callback(loc.Query().Get("state"), "good-code", true); w.Header().Get("Location") != origin+"/login?erro=login" {
		t.Fatalf("replayed callback: %q", w.Header().Get("Location"))
	}
	if w := callback("x", "", false); w.Header().Get("Location") != origin+"/login?erro=login" {
		t.Fatalf("unknown state: %q", w.Header().Get("Location"))
	}
	req := httptest.NewRequest("GET", "/api/v1/auth/callback?error=access_denied&error_description=<script>", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Header().Get("Location") != origin+"/login?erro=provedor" {
		t.Fatalf("provider error: %q", rec.Header().Get("Location"))
	}
}

func TestEvents_StreamClosesWhenTheSessionEnds(t *testing.T) {
	r, _ := newRouter(t, func(h *handler.Handlers) { h.Keepalive = 20 * time.Millisecond })
	srv := httptest.NewServer(r)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/events", nil)
	req.AddCookie(&http.Cookie{
		Name:  sessionCookie,
		Value: viewerSession,
	})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only test response
	sc := bufio.NewScanner(resp.Body)
	next := func() string {
		for sc.Scan() {
			if l := sc.Text(); strings.HasPrefix(l, "event: ") {
				return strings.TrimPrefix(l, "event: ")
			}
		}
		return ""
	}
	if e := next(); e != "resync" {
		t.Fatalf("first event %q", e)
	}
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", true); w.Code != http.StatusOK {
		t.Fatalf("logout: %d", w.Code)
	}
	if e := next(); e != "session_expired" {
		t.Fatalf("event after logout %q, want session_expired", e)
	}
	if e := next(); e != "" || sc.Err() != nil { // EOF, not the context deadline
		t.Fatalf("stream still open: event %q, err %v", e, sc.Err())
	}
}
