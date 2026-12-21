package http_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
	"github.com/raykavin/infra-lens/internal/usecase/user"
)

const (
	sessionCookie   = "il_session"
	adminSession    = "admin-session"
	operatorSession = "operator-session"
	viewerSession   = "viewer-session"
)

// The seeded accounts' passwords.
const (
	adminPassword  = "senha-do-admin-123"
	viewerPassword = "senha-do-viewer-123"
)

// authStore is an in-memory store of accounts and sessions: the real auth
// and user services run on top of it, so the tests exercise the actual
// sign-in, session resolution, profiles and gobox middleware.
type authStore struct {
	mu       sync.Mutex
	users    map[uint]*entity.User
	sessions map[string]*entity.AuthSession
	next     uint
	now      time.Time
}

func (s *authStore) clock() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *authStore) advance(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(d)
}

func key(b []byte) string { return string(b) }

func tokenHash(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

type userStore struct{ s *authStore }

func (u userStore) Create(_ context.Context, usr *entity.User) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	for _, x := range u.s.users {
		if x.Username == usr.Username {
			return errs.ErrConflict
		}
	}
	u.s.next++
	usr.ID = u.s.next
	cp := *usr
	u.s.users[usr.ID] = &cp
	return nil
}

func (u userStore) Get(_ context.Context, id uint) (*entity.User, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	if usr, ok := u.s.users[id]; ok {
		cp := *usr
		return &cp, nil
	}
	return nil, errs.ErrNotFound
}

func (u userStore) GetByUsername(_ context.Context, name string) (*entity.User, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	for _, usr := range u.s.users {
		if usr.Username == name {
			cp := *usr
			return &cp, nil
		}
	}
	return nil, errs.ErrNotFound
}

func (u userStore) List(context.Context) ([]entity.User, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	var out []entity.User
	for _, usr := range u.s.users {
		out = append(out, *usr)
	}
	slices.SortFunc(out, func(a, b entity.User) int { return int(a.ID) - int(b.ID) })
	return out, nil
}

func (u userStore) Update(_ context.Context, usr *entity.User) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	for _, x := range u.s.users {
		if x.ID != usr.ID && x.Username == usr.Username {
			return errs.ErrConflict
		}
	}
	cp := *usr
	u.s.users[usr.ID] = &cp
	return nil
}

func (u userStore) RecordFailure(_ context.Context, id uint, failures int, until *time.Time) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.s.users[id].FailedLogins, u.s.users[id].LockedUntil = failures, until
	return nil
}

func (u userStore) RecordLogin(_ context.Context, id uint, at time.Time) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	usr := u.s.users[id]
	usr.FailedLogins, usr.LockedUntil, usr.LastLoginAt = 0, nil, &at
	return nil
}

func (u userStore) LockAdmins(context.Context) error { return nil }

func (u userStore) AnyPassword(context.Context) (bool, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	for _, usr := range u.s.users {
		if usr.PasswordHash != "" {
			return true, nil
		}
	}
	return false, nil
}

func (u userStore) CountActiveAdmins(context.Context) (int, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	n := 0
	for _, usr := range u.s.users {
		if usr.Profile == "admin" && usr.DisabledAt == nil {
			n++
		}
	}
	return n, nil
}

type sessionStore struct{ s *authStore }

func (r sessionStore) Create(_ context.Context, sess *entity.AuthSession) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	r.s.next++
	sess.ID = r.s.next
	cp := *sess
	r.s.sessions[key(sess.TokenHash)] = &cp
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

func (r sessionStore) DeleteByUser(_ context.Context, userID, keep uint) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for k, sess := range r.s.sessions {
		if sess.UserID == userID && sess.ID != keep {
			delete(r.s.sessions, k)
		}
	}
	return nil
}

func (r sessionStore) DeleteExpired(context.Context, time.Time, time.Time) (int64, error) {
	return 0, nil
}

// fastHasher stands in for argon2id: the tests check flows, not hashing.
type fastHasher struct{}

func (fastHasher) Hash(p string) (string, error) { return "h:" + p, nil }
func (fastHasher) Verify(encoded, p string) bool {
	return encoded != "" && subtle.ConstantTimeCompare([]byte(encoded), []byte("h:"+p)) == 1
}

// newAuth returns the auth and user services with one signed-in account
// per profile (admin, operator, viewer: ids 1, 2, 3).
func newAuth() (*authuc.Service, *user.Service, *authStore) {
	st := &authStore{users: map[uint]*entity.User{}, sessions: map[string]*entity.AuthSession{},
		now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	for _, s := range []struct{ tok, profile, password string }{
		{adminSession, "admin", adminPassword}, {operatorSession, "operator", "senha-do-operator-1"}, {viewerSession, "viewer", viewerPassword},
	} {
		st.next++
		st.users[st.next] = &entity.User{ID: st.next, Username: s.profile, Name: "Conta " + s.profile, Profile: s.profile,
			PasswordHash: "h:" + s.password}
		st.sessions[key(tokenHash(s.tok))] = &entity.AuthSession{ID: 100 + st.next, TokenHash: tokenHash(s.tok), UserID: st.next,
			CreatedAt: st.now, LastSeenAt: st.now, ExpiresAt: st.now.Add(12 * time.Hour)}
	}
	rec := testRecorder()
	auth := &authuc.Service{
		Users:    userStore{st},
		Sessions: sessionStore{st},
		Hasher:   fastHasher{},
		Tx:       txRunner{},
		Audit:    rec,
		Log:      nopLogger{},
		Now:      st.clock,
		Cfg:      authuc.Config{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour, MaxFailures: 5, LockDuration: 15 * time.Minute},
	}
	users := &user.Service{Users: userStore{st}, Sessions: sessionStore{st}, Hasher: fastHasher{}, Tx: txRunner{}, Audit: rec, Now: st.clock}
	return auth, users, st
}

func sessionOf(w *httptest.ResponseRecorder) *http.Cookie {
	for _, ck := range w.Result().Cookies() {
		if ck.Name == sessionCookie {
			return ck
		}
	}
	return nil
}

func login(t *testing.T, r http.Handler, username, password string) (*httptest.ResponseRecorder, envelope) {
	t.Helper()
	return doAs(t, r, "", "POST", "/api/v1/auth/login", fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), true)
}

func TestAuth_EveryRouteButSignInNeedsASession(t *testing.T) {
	r, _ := newRouter(t)
	public := map[string]bool{"/healthz": true, "/api/v1/auth/login": true, "/api/v1/auth/setup": true, "/api/v1/auth/logout": true}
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

func TestAuth_PermissionsFollowTheProfile(t *testing.T) {
	r, _ := newRouter(t)
	privileged := []struct{ method, path, body string }{
		{"POST", "/api/v1/credentials/generate", `{"items":[{"name":"x"}]}`},
		{"DELETE", "/api/v1/credentials/1", ""},
		{"POST", "/api/v1/key-operations/install", `{}`},
		{"GET", "/api/v1/key-operations/1", ""},
		{"POST", "/api/v1/audit/search", `{}`},
		{"GET", "/api/v1/users", ""},
		{"POST", "/api/v1/users", `{}`},
		{"POST", "/api/v1/users/3/password", `{}`},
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

func TestAuth_SessionReturnsUserAndEffectivePermissions(t *testing.T) {
	r, _ := newRouter(t)
	w, env := doAs(t, r, operatorSession, "GET", "/api/v1/auth/session", "", false)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var s struct {
		User        struct{ Name, Username string }
		Profiles    []string
		Permissions []string
	}
	if err := json.Unmarshal(env.Data, &s); err != nil {
		t.Fatal(err)
	}
	if s.User.Name != "Conta operator" || s.User.Username != "operator" || !slices.Equal(s.Profiles, []string{"operator"}) ||
		!slices.Contains(s.Permissions, "servers:write") || slices.Contains(s.Permissions, "credentials:write") {
		t.Fatalf("session %s", env.Data)
	}
	if strings.Contains(w.Body.String(), "h:") {
		t.Fatal("password hash in the session response")
	}
}

func TestAuth_SignInWithUsernameAndPassword(t *testing.T) {
	r, _ := newRouter(t)
	if w, _ := doAs(t, r, "", "POST", "/api/v1/auth/login", `{"username":"viewer","password":"`+viewerPassword+`"}`, false); w.Code != http.StatusForbidden {
		t.Fatalf("sign-in without CSRF token: %d", w.Code)
	}
	for _, bad := range []struct{ user, pass string }{{"viewer", "wrong-password-123"}, {"nobody", viewerPassword}} {
		w, env := login(t, r, bad.user, bad.pass)
		if w.Code != http.StatusUnauthorized || env.Errors[0].Code != "ERR_INVALID_CREDENTIALS" || sessionOf(w) != nil {
			t.Fatalf("%s: %d %s", bad.user, w.Code, w.Body)
		}
	}
	if w, env := doAs(t, r, "", "POST", "/api/v1/auth/login", `{"username":"viewer"}`, true); w.Code != http.StatusBadRequest ||
		env.Errors[0].Details["field"] != "password" {
		t.Fatalf("missing password: %d %s", w.Code, w.Body)
	}

	w, _ := login(t, r, "  Viewer ", viewerPassword) // the username ignores case and spaces
	ck := sessionOf(w)
	if w.Code != http.StatusNoContent || ck == nil || ck.Value == "" || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.MaxAge <= 0 {
		t.Fatalf("sign-in: %d cookie %+v", w.Code, ck)
	}
	if strings.Contains(w.Body.String(), ck.Value) {
		t.Fatal("session token in the response body")
	}
	if w, env := doAs(t, r, ck.Value, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusOK ||
		!strings.Contains(string(env.Data), `"viewer"`) {
		t.Fatalf("new session: %d %s", w.Code, w.Body)
	}
}

func TestAuth_RepeatedWrongPasswordsLockTheAccountForAWhile(t *testing.T) {
	var st *authStore
	r, _ := newRouter(t, func(h *handler.Handlers) { st = storeOf(h); h.Now = st.clock })
	for range 5 {
		if w, _ := login(t, r, "viewer", "wrong-password-123"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", w.Code)
		}
	}
	// Locked: even the right password gets the same answer.
	if w, env := login(t, r, "viewer", viewerPassword); w.Code != http.StatusUnauthorized || env.Errors[0].Code != "ERR_INVALID_CREDENTIALS" {
		t.Fatalf("locked account: %d %s", w.Code, w.Body)
	}
	if w, env := doAs(t, r, adminSession, "GET", "/api/v1/users", "", false); w.Code != http.StatusOK ||
		!strings.Contains(string(env.Data), `"locked":true`) {
		t.Fatalf("admins see the lock: %d %s", w.Code, w.Body)
	}
	st.advance(16 * time.Minute)
	if w, _ := login(t, r, "viewer", viewerPassword); w.Code != http.StatusNoContent {
		t.Fatalf("after the lock: %d %s", w.Code, w.Body)
	}
}

func TestAuth_DisabledAccountsAreOut(t *testing.T) {
	r, _ := newRouter(t)
	w, env := doAs(t, r, adminSession, "PATCH", "/api/v1/users/3", `{"name":"Conta viewer","profile":"viewer","disabled":true}`, true)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"disabled":true`) {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("a disabled account's session survived: %d", w.Code)
	}
	if w, env := login(t, r, "viewer", viewerPassword); w.Code != http.StatusForbidden || env.Errors[0].Code != "ERR_ACCOUNT_DISABLED" {
		t.Fatalf("disabled sign-in: %d %s", w.Code, w.Body)
	}
	if w, env := login(t, r, "viewer", "wrong-password-123"); w.Code != http.StatusUnauthorized || env.Errors[0].Code != "ERR_INVALID_CREDENTIALS" {
		t.Fatalf("a wrong password tells nothing about the account: %d %s", w.Code, w.Body)
	}
}

func TestAuth_FirstAccessCreatesTheAdministratorOnce(t *testing.T) {
	var st *authStore
	r, _ := newRouter(t, func(h *handler.Handlers) {
		st = storeOf(h)
		// Before local accounts: only the built-in administrator, without a password.
		st.users = map[uint]*entity.User{1: {ID: 1, Username: "admin", Name: "Administrador padrão", Profile: "admin"}}
		st.sessions = map[string]*entity.AuthSession{}
	})
	if w, env := doAs(t, r, "", "GET", "/api/v1/auth/setup", "", false); w.Code != http.StatusOK || string(env.Data) != `{"required":true}` {
		t.Fatalf("setup status: %d %s", w.Code, w.Body)
	}
	if w, _ := login(t, r, "admin", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("no password: %d", w.Code)
	}
	if w, env := doAs(t, r, "", "POST", "/api/v1/auth/setup", `{"username":"ana","password":"curta"}`, true); w.Code != http.StatusBadRequest ||
		env.Errors[0].Details["field"] != "password" {
		t.Fatalf("short password: %d %s", w.Code, w.Body)
	}
	w, _ := doAs(t, r, "", "POST", "/api/v1/auth/setup", `{"username":"Ana","name":"Ana Souza","password":"uma senha longa e boa"}`, true)
	ck := sessionOf(w)
	if w.Code != http.StatusNoContent || ck == nil || !ck.HttpOnly {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	if w, env := doAs(t, r, ck.Value, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusOK ||
		!strings.Contains(string(env.Data), `"id":1`) || !strings.Contains(string(env.Data), `"username":"ana"`) ||
		!strings.Contains(string(env.Data), `"profiles":["admin"]`) {
		t.Fatalf("the built-in administrator became the account (its data stays): %d %s", w.Code, w.Body)
	}
	if _, env := doAs(t, r, "", "GET", "/api/v1/auth/setup", "", false); string(env.Data) != `{"required":false}` {
		t.Fatalf("setup still pending: %s", env.Data)
	}
	if w, env := doAs(t, r, "", "POST", "/api/v1/auth/setup", `{"username":"intruso","password":"outra senha longa"}`, true); w.Code != http.StatusConflict ||
		env.Errors[0].Code != "ERR_SETUP_DONE" {
		t.Fatalf("a second first access: %d %s", w.Code, w.Body)
	}
	if w, _ := login(t, r, "ana", "uma senha longa e boa"); w.Code != http.StatusNoContent {
		t.Fatalf("sign-in after the first access: %d", w.Code)
	}
}

func TestAuth_ChangeOwnPasswordEndsTheOtherSessions(t *testing.T) {
	r, _ := newRouter(t)
	w, _ := login(t, r, "viewer", viewerPassword)
	other := sessionOf(w).Value
	if w, env := doAs(t, r, viewerSession, "POST", "/api/v1/account/password",
		`{"current_password":"wrong-password-123","new_password":"nova senha comprida"}`, true); w.Code != http.StatusBadRequest ||
		env.Errors[0].Details["field"] != "current_password" {
		t.Fatalf("wrong current password: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/account/password",
		`{"current_password":"`+viewerPassword+`","new_password":"nova senha comprida"}`, true); w.Code != http.StatusNoContent {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusOK {
		t.Fatalf("the session that changed it ends: %d", w.Code)
	}
	if w, _ := doAs(t, r, other, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("another session survived: %d", w.Code)
	}
	if w, _ := login(t, r, "viewer", viewerPassword); w.Code != http.StatusUnauthorized {
		t.Fatalf("the old password still works: %d", w.Code)
	}
	if w, _ := login(t, r, "viewer", "nova senha comprida"); w.Code != http.StatusNoContent {
		t.Fatalf("the new password: %d", w.Code)
	}
}

func TestUsers_AdministratorsManageTheAccounts(t *testing.T) {
	r, _ := newRouter(t)
	w, env := doAs(t, r, adminSession, "POST", "/api/v1/users",
		`{"username":"Bruno.Lima","name":"Bruno Lima","email":"bruno@example.test","profile":"operator","password":"senha inicial boa"}`, true)
	if w.Code != http.StatusCreated || !strings.Contains(string(env.Data), `"username":"bruno.lima"`) || strings.Contains(w.Body.String(), "senha inicial") ||
		strings.Contains(w.Body.String(), "h:") {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if w, env := doAs(t, r, adminSession, "POST", "/api/v1/users",
		`{"username":"bruno.lima","profile":"viewer","password":"outra senha boa"}`, true); w.Code != http.StatusBadRequest ||
		env.Errors[0].Details["field"] != "username" {
		t.Fatalf("taken username: %d %s", w.Code, w.Body)
	}
	if w, env := doAs(t, r, adminSession, "POST", "/api/v1/users", `{"username":"x y","profile":"root","password":"senha inicial boa"}`, true); w.Code != http.StatusBadRequest ||
		len(env.Errors) == 0 {
		t.Fatalf("invalid account: %d %s", w.Code, w.Body)
	}
	if w, _ := login(t, r, "bruno.lima", "senha inicial boa"); w.Code != http.StatusNoContent {
		t.Fatalf("the new account signs in: %d", w.Code)
	}

	// A new password from an administrator ends the account's sessions.
	if w, _ := doAs(t, r, adminSession, "POST", "/api/v1/users/3/password", `{"password":"redefinida pelo admin"}`, true); w.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("session after a reset: %d", w.Code)
	}
	if w, _ := login(t, r, "viewer", "redefinida pelo admin"); w.Code != http.StatusNoContent {
		t.Fatalf("reset password: %d", w.Code)
	}

	// A profile change applies at the account's next request.
	if w, _ := doAs(t, r, adminSession, "PATCH", "/api/v1/users/2", `{"name":"Conta operator","profile":"viewer","disabled":false}`, true); w.Code != http.StatusOK {
		t.Fatalf("demote: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, operatorSession, "POST", "/api/v1/servers", `{}`, true); w.Code != http.StatusForbidden {
		t.Fatalf("the old profile still applies: %d", w.Code)
	}

	// Nobody disables or demotes themselves.
	if w, env := doAs(t, r, adminSession, "PATCH", "/api/v1/users/1", `{"name":"x","profile":"viewer","disabled":false}`, true); w.Code != http.StatusConflict ||
		env.Errors[0].Code != "ERR_OWN_ACCOUNT" {
		t.Fatalf("self demotion: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, adminSession, "PATCH", "/api/v1/users/99", `{"profile":"viewer","disabled":false}`, true); w.Code != http.StatusNotFound {
		t.Fatalf("unknown user: %d", w.Code)
	}
}

func TestAuth_LogoutNeedsCSRFAndEndsTheSession(t *testing.T) {
	r, _ := newRouter(t)
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF token: %d", w.Code)
	}
	w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", true)
	if w.Code != http.StatusNoContent {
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
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", true); w.Code != http.StatusNoContent {
		t.Fatalf("second logout: %d", w.Code)
	}
}

func TestAuth_IdleAndExpiredSessionsEnd(t *testing.T) {
	var st *authStore
	r, _ := newRouter(t, func(h *handler.Handlers) { st = storeOf(h) })
	st.advance(61 * time.Minute) // past the idle timeout (1 h) without requests
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/auth/session", "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("idle session: %d", w.Code)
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
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/auth/logout", "", true); w.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", w.Code)
	}
	if e := next(); e != "session_expired" {
		t.Fatalf("event after logout %q, want session_expired", e)
	}
	if e := next(); e != "" || sc.Err() != nil { // EOF, not the context deadline
		t.Fatalf("stream still open: event %q, err %v", e, sc.Err())
	}
}

// storeOf is the in-memory store behind the router's auth service.
func storeOf(h *handler.Handlers) *authStore { return h.Auth.Users.(userStore).s }

func testRecorder() *audit.Recorder {
	return &audit.Recorder{Repo: auditRepo{}, Log: nopLogger{}, Now: time.Now}
}
