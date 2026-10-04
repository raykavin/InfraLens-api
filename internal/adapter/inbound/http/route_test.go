package http_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/pagination"

	api "github.com/raykavin/infra-lens/internal/adapter/inbound/http"
	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/eventbus"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/account"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
	"github.com/raykavin/infra-lens/internal/usecase/query"
	"github.com/raykavin/infra-lens/internal/usecase/server"
	settingsuc "github.com/raykavin/infra-lens/internal/usecase/settings"
)

// Hand-written doubles; embedded interfaces panic on unexpected calls.

type credRepo struct {
	port.CredentialRepository
	mu   sync.Mutex
	byID map[uint]*entity.Credential
}

func (r *credRepo) Create(_ context.Context, c *entity.Credential) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.byID {
		if strings.EqualFold(x.Name, c.Name) {
			return errs.ErrConflict
		}
	}
	c.ID = uint(len(r.byID) + 1)
	r.byID[c.ID] = c
	return nil
}

func (r *credRepo) GetByID(_ context.Context, id uint) (*entity.Credential, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.byID[id]; ok {
		return c, nil
	}
	return nil, errs.ErrNotFound
}

type serverRepo struct{ port.ServerRepository }

func (serverRepo) GetByID(context.Context, uint) (*entity.Server, error) {
	return nil, errs.ErrNotFound
}
func (serverRepo) ListByCredential(context.Context, uint) ([]entity.Server, error) {
	return nil, nil
}

type containerRepo struct{ port.ContainerRepository }

func (containerRepo) GetByID(context.Context, uint) (*entity.Container, error) {
	return nil, errs.ErrNotFound
}
func (containerRepo) Search(context.Context, port.ContainerFilter, pagination.Page, []pagination.Sort) (pagination.Result[port.ContainerListItem], error) {
	return pagination.NewResult([]port.ContainerListItem{}, 0, pagination.Page{
		Number:  1,
		PerPage: 20,
	}), nil
}

type installRepo struct{ port.KeyInstallationRepository }

func (installRepo) ListByCredential(context.Context, uint) ([]entity.KeyInstallation, error) {
	return nil, nil
}

type auditRepo struct{ port.AuditRepository }

func (auditRepo) Insert(context.Context, *entity.AuditEvent) error { return nil }

type txRunner struct{}

func (txRunner) RunInTransaction(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

type keys struct{ port.KeyManager }

func (keys) GenerateEd25519(string) (port.KeyMaterial, error) {
	return port.KeyMaterial{
		PrivateKeyPEM: []byte("-----BEGIN OPENSSH PRIVATE KEY-----SECRET"),
		PublicKey:     "ssh-ed25519 AAAATEST infra-lens",
		Fingerprint:   "SHA256:test",
		Algorithm:     "ssh-ed25519",
	}, nil
}

type enc struct{}

func (enc) Encrypt(b []byte) ([]byte, error) { return append([]byte("enc:"), b...), nil }
func (enc) Decrypt(b []byte) ([]byte, error) { return append([]byte(nil), b[4:]...), nil } // a copy, like AES-GCM: callers clear it

type nopLogger struct{}

func (l nopLogger) WithField(string, any) port.Logger     { return l }
func (l nopLogger) WithFields(map[string]any) port.Logger { return l }
func (l nopLogger) WithError(error) port.Logger           { return l }
func (nopLogger) Print(...any)                            {}
func (nopLogger) Debug(...any)                            {}
func (nopLogger) Info(...any)                             {}
func (nopLogger) Warn(...any)                             {}
func (nopLogger) Error(...any)                            {}
func (nopLogger) Fatal(...any)                            {}
func (nopLogger) Panic(...any)                            {}
func (nopLogger) Printf(string, ...any)                   {}
func (nopLogger) Debugf(string, ...any)                   {}
func (nopLogger) Infof(string, ...any)                    {}
func (nopLogger) Warnf(string, ...any)                    {}
func (nopLogger) Errorf(string, ...any)                   {}
func (nopLogger) Fatalf(string, ...any)                   {}
func (nopLogger) Panicf(string, ...any)                   {}

const origin = "http://localhost:8080"

// newRouter wires the real routes and middleware (gobox Authorization,
// RequireRole, CSRF) with the in-memory session store of auth_test.go.
func newRouter(t *testing.T, tweak ...func(*handler.Handlers)) (*gin.Engine, *eventbus.Hub) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	hub := eventbus.New()
	now := time.Now
	rec := &audit.Recorder{
		Repo: auditRepo{},
		Log:  nopLogger{},
		Now:  now,
	}
	creds := &credential.Service{
		Repo:     &credRepo{byID: map[uint]*entity.Credential{}},
		Servers:  serverRepo{},
		Installs: installRepo{},
		Keys:     keys{},
		Enc:      enc{},
		Tx:       txRunner{},
		Audit:    rec,
		Events:   hub,
		Now:      now,
	}
	authSvc := newAuth()
	h := &handler.Handlers{
		Servers: &server.Service{
			Servers:    serverRepo{},
			Containers: containerRepo{},
		},
		Credentials: creds,
		Audit:       rec,
		Hub:         hub,
		Query: &query.Service{
			Servers:    serverRepo{},
			Containers: containerRepo{},
		},
		Log:       nopLogger{},
		Now:       now,
		Keepalive: time.Hour,
		Settings: &settingsuc.Service{
			Repo:     &settingsRepo{},
			Servers:  knownServer{},
			Defaults: testDefaults(),
			Audit:    rec,
			Events:   hub,
			Log:      nopLogger{},
			Now:      now,
		},
		Account: &account.Service{
			Repo: &prefRepo{},
			Tx:   txRunner{},
			Now:  now,
		},
		Access: handler.AccessInfo{
			Issuer:     "https://sso.test",
			RolesClaim: "roles",
		},
		HealthCheck: func(context.Context) (any, bool) { return map[string]string{"database": "up"}, true },
		Auth:        authSvc,
		Cookies: handler.SessionCookies{
			Name:     sessionCookie,
			Path:     "/",
			SameSite: http.SameSiteStrictMode,
			AppURL:   origin + "/",
			MaxLogin: 10 * time.Minute,
		},
	}
	for _, f := range tweak {
		f(h)
	}
	r := gin.New()
	api.Register(r, h, api.Options{
		AllowedOrigins: []string{origin},
		SessionCookie:  sessionCookie,
		Verifier: &api.SessionVerifier{
			Auth:     authSvc,
			Mapping:  authSvc.Cfg.Mapping,
			ClientID: "infra-lens",
		},
	})
	api.RegisterHealth(r, h)
	return r, hub
}

type envelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Errors  []struct {
		Code    string            `json:"code"`
		Message string            `json:"message"`
		Details map[string]string `json:"details"`
	} `json:"errors"`
}

// do sends the request as an administrator.
func do(t *testing.T, r http.Handler, method, path, body string, csrf bool) (*httptest.ResponseRecorder, envelope) {
	t.Helper()
	return doAs(t, r, adminSession, method, path, body, csrf)
}

// doAs sends the request with the given session token ("" for none).
func doAs(t *testing.T, r http.Handler, session, method, path, body string, csrf bool) (*httptest.ResponseRecorder, envelope) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if session != "" {
		req.AddCookie(&http.Cookie{
			Name:  sessionCookie,
			Value: session,
		})
	}
	if csrf {
		req.AddCookie(&http.Cookie{
			Name:  "csrf_token",
			Value: "tok",
		})
		req.Header.Set("X-CSRF-Token", "tok")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var env envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env) // non-JSON bodies are checked by the caller
	return w, env
}

func TestCSRF_MutatingRequestsNeedTheToken(t *testing.T) {
	r, _ := newRouter(t)
	body := `{"items":[{"name":"deploy"}]}`
	if w, _ := do(t, r, "POST", "/api/v1/credentials/generate", body, false); w.Code != http.StatusForbidden {
		t.Fatalf("without token: %d", w.Code)
	}
	w, _ := do(t, r, "GET", "/api/v1/credentials/1", "", false)
	if !strings.Contains(w.Header().Get("Set-Cookie"), "csrf_token=") || !strings.Contains(w.Header().Get("Set-Cookie"), "SameSite=Strict") {
		t.Fatalf("csrf cookie not issued: %q", w.Header().Get("Set-Cookie"))
	}
}

func TestGenerate_CreatesAndNeverReturnsThePrivateKey(t *testing.T) {
	r, _ := newRouter(t)
	w, env := do(t, r, "POST", "/api/v1/credentials/generate", `{"items":[{"name":"deploy","description":"ci"}]}`, true)
	if w.Code != http.StatusCreated || !env.Success {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b := w.Body.String(); strings.Contains(b, "SECRET") || strings.Contains(strings.ToLower(b), "private") {
		t.Fatalf("private key material in response: %s", b)
	}
	var list []map[string]any
	if err := json.Unmarshal(env.Data, &list); err != nil || list[0]["public_key"] != "ssh-ed25519 AAAATEST infra-lens" {
		t.Fatalf("data %s", env.Data)
	}

	if w, env := do(t, r, "POST", "/api/v1/credentials/generate", `{"items":[{"name":"DEPLOY"}]}`, true); w.Code != http.StatusConflict || env.Errors[0].Code != "ERR_CONFLICT" {
		t.Fatalf("duplicate: %d %s", w.Code, w.Body)
	}

	w, _ = do(t, r, "GET", "/api/v1/credentials/1/public-key", "", false)
	if w.Code != 200 || w.Body.String() != "ssh-ed25519 AAAATEST infra-lens\n" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="deploy.pub"` {
		t.Fatalf("download %d %q %q", w.Code, w.Body, w.Header().Get("Content-Disposition"))
	}
}

func TestValidation_ReportsJSONFieldNames(t *testing.T) {
	r, _ := newRouter(t)
	cases := map[string]struct{ body, field string }{
		"bind":      {`{"items":[{"description":"x"}]}`, "items[0].name"},
		"empty":     {`{"items":[]}`, "items"},
		"malformed": {`{"items":`, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, env := do(t, r, "POST", "/api/v1/credentials/generate", tc.body, true)
			if w.Code != http.StatusBadRequest || len(env.Errors) == 0 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if tc.field != "" && env.Errors[0].Details["field"] != tc.field {
				t.Fatalf("field %q, want %q", env.Errors[0].Details["field"], tc.field)
			}
			if strings.Contains(w.Body.String(), "Key: '") {
				t.Fatal("raw validator message leaked")
			}
		})
	}
}

func TestBulkInstall_ValidatesServerList(t *testing.T) {
	r, _ := newRouter(t)
	w, env := do(t, r, "POST", "/api/v1/key-operations/install-bulk",
		`{"server_ids":[],"credential_id":1,"access":{"password":"x"}}`, true)
	if w.Code != http.StatusBadRequest || env.Errors[0].Details["field"] != "server_ids" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), `"x"`) {
		t.Fatal("temporary password echoed back")
	}
}

func TestNotFound(t *testing.T) {
	r, _ := newRouter(t)
	for _, path := range []string{"/api/v1/servers/99", "/api/v1/servers/abc", "/api/v1/credentials/42"} {
		if w, env := do(t, r, "GET", path, "", false); w.Code != http.StatusNotFound || env.Errors[0].Code != "ERR_NOT_FOUND" {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestCORS_OnlyListedOrigins(t *testing.T) {
	r, _ := newRouter(t)
	for o, want := range map[string]string{origin: origin, "http://evil.example": ""} {
		req := httptest.NewRequest("OPTIONS", "/api/v1/servers/search", nil)
		req.Header.Set("Origin", o)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != want {
			t.Errorf("origin %s: allow %q", o, got)
		}
	}
}

func TestEvents_ResyncThenPublishedEvents(t *testing.T) {
	r, hub := newRouter(t)
	srv := httptest.NewServer(r)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/events", nil)
	req.AddCookie(&http.Cookie{
		Name:  sessionCookie,
		Value: adminSession,
	})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only test response
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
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
	for hub.Subscribers() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	hub.Publish(port.Event{
		Type:     port.EventAlertChanged,
		ServerID: 1,
		At:       time.Now(),
	})
	if e := next(); e != port.EventAlertChanged {
		t.Fatalf("event %q", e)
	}
}

func TestHealth(t *testing.T) {
	r, _ := newRouter(t)
	if w, env := do(t, r, "GET", "/healthz", "", false); w.Code != 200 || !env.Success {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestDockerRoutes_ValidateAndMapErrors(t *testing.T) {
	r, _ := newRouter(t)
	cases := []struct {
		method, path, body string
		code               int
		field              string
	}{
		{"POST", "/api/v1/containers/search", `{"health":"sick"}`, http.StatusBadRequest, "health"},
		{"POST", "/api/v1/containers/search", `{"sort":"env"}`, http.StatusBadRequest, "sort"},
		{"POST", "/api/v1/containers/search", `{"query":"web","states":["running"]}`, http.StatusOK, ""},
		{"PATCH", "/api/v1/containers/9/policy", `{"expect_running":true}`, http.StatusBadRequest, "ignore_alerts"},
		{"PATCH", "/api/v1/containers/9/policy", `{"expect_running":true,"ignore_alerts":false}`, http.StatusNotFound, ""},
		{"GET", "/api/v1/containers/9", "", http.StatusNotFound, ""},
		{"GET", "/api/v1/servers/9/docker", "", http.StatusNotFound, ""},
		{"PATCH", "/api/v1/servers/9/docker", `{}`, http.StatusBadRequest, "enabled"},
		{"PATCH", "/api/v1/servers/9/docker", `{"enabled":true}`, http.StatusNotFound, ""},
	}
	for _, tc := range cases {
		w, env := do(t, r, tc.method, tc.path, tc.body, true)
		if w.Code != tc.code || (tc.field != "" && (len(env.Errors) == 0 || env.Errors[0].Details["field"] != tc.field)) {
			t.Errorf("%s %s %s: %d %s", tc.method, tc.path, tc.body, w.Code, w.Body)
		}
	}
}
