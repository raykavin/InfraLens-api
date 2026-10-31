package http_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
)

// testDefaults mirror configs/api.example.yml.
func testDefaults() ds.Values {
	t := func(w, c float64) dm.Threshold {
		return dm.Threshold{
			Warning:  w,
			Critical: c,
		}
	}
	return ds.Values{
		Monitoring: ds.Monitoring{
			CollectInterval:   time.Minute,
			ConnectTimeout:    10 * time.Second,
			CommandTimeout:    20 * time.Second,
			MaxConcurrent:     10,
			ConfirmFailures:   3,
			RecoverySuccesses: 2,
		},
		Alerts: ds.Alerts{
			CPU:                t(85, 95),
			Memory:             t(85, 95),
			Swap:               t(50, 80),
			Disk:               t(80, 90),
			Inodes:             t(80, 90),
			Hysteresis:         5,
			MinConsecutive:     2,
			PartialCollections: 3,
		},
		Docker: ds.Docker{
			CollectInterval: time.Minute,
			CommandTimeout:  30 * time.Second,
			MaxConcurrent:   5,
			ConfirmFailures: 3,
			Alerts: ds.DockerAlerts{
				CPU:           t(85, 95),
				Memory:        t(85, 95),
				Restarts:      t(3, 10),
				RestartWindow: time.Hour,
			},
		},
		Retention: ds.Retention{
			Metrics:         720 * time.Hour,
			Events:          4320 * time.Hour,
			Deliveries:      720 * time.Hour,
			CleanupInterval: time.Hour,
		},
		Notifications: ds.Notifications{
			WebhookMaxTimeout: 10 * time.Second,
			MaxAttempts:       5,
		},
	}
}

type settingsRepo struct {
	mu      sync.Mutex
	global  port.SettingsRecord
	servers map[uint]port.SettingsRecord
}

func (r *settingsRepo) Global(context.Context) (port.SettingsRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.global, nil
}

func (r *settingsRepo) SaveGlobal(_ context.Context, rec port.SettingsRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.global = rec
	return nil
}

func (r *settingsRepo) Servers(context.Context) (map[uint]port.SettingsRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.servers), nil
}

func (r *settingsRepo) SaveServer(_ context.Context, id uint, rec port.SettingsRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.servers == nil {
		r.servers = map[uint]port.SettingsRecord{}
	}
	if len(rec.Overrides) == 0 {
		delete(r.servers, id)
	} else {
		r.servers[id] = rec
	}
	return nil
}

type prefRepo struct {
	mu   sync.Mutex
	docs map[uint]port.Preferences
}

func (r *prefRepo) Get(_ context.Context, userID uint) (port.Preferences, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if d, ok := r.docs[userID]; ok {
		return maps.Clone(d), time.Now(), nil
	}
	return port.Preferences{}, time.Time{}, nil
}

func (r *prefRepo) GetForUpdate(ctx context.Context, userID uint) (port.Preferences, time.Time, error) {
	return r.Get(ctx, userID)
}

func (r *prefRepo) Save(_ context.Context, userID uint, p port.Preferences, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.docs == nil {
		r.docs = map[uint]port.Preferences{}
	}
	r.docs[userID] = maps.Clone(p)
	return nil
}

// knownServer knows server 7 only.
type knownServer struct{ port.ServerRepository }

func (knownServer) GetByID(_ context.Context, id uint) (*entity.Server, error) {
	if id == 7 {
		return &entity.Server{
			BaseModel: entity.BaseModel{ID: 7},
			Name:      "web-07",
		}, nil
	}
	return nil, errs.ErrNotFound
}

type settingsBody struct {
	Fields []struct {
		Key       string
		Value     float64
		Inherited float64
		Override  *float64
	}
	UpdatedBy string     `json:"updated_by"`
	UpdatedAt *time.Time `json:"updated_at"`
}

func (b settingsBody) field(t *testing.T, key string) (value, inherited float64, override *float64) {
	t.Helper()
	for _, f := range b.Fields {
		if f.Key == key {
			return f.Value, f.Inherited, f.Override
		}
	}
	t.Fatalf("no field %s", key)
	return 0, 0, nil
}

func decode[T any](t *testing.T, env envelope) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(env.Data, &out); err != nil {
		t.Fatalf("%v: %s", err, env.Data)
	}
	return out
}

func TestSettings_OperatorsReadAndOnlyAdminsChange(t *testing.T) {
	var h *handler.Handlers
	r, _ := newRouter(t, func(x *handler.Handlers) { h = x })
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/settings", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("viewer read: %d", w.Code)
	}
	w, env := doAs(t, r, operatorSession, "GET", "/api/v1/settings", "", false)
	if w.Code != http.StatusOK {
		t.Fatalf("operator read: %d %s", w.Code, w.Body)
	}
	if v, inh, o := decode[settingsBody](t, env).field(t, "monitoring.collect_interval"); v != 60 || inh != 60 || o != nil {
		t.Fatalf("before: %v %v %v", v, inh, o)
	}

	body := `{"overrides":{"monitoring.collect_interval":120,"alerts.cpu.warning":85}}`
	if w, _ := doAs(t, r, operatorSession, "PUT", "/api/v1/settings", body, true); w.Code != http.StatusForbidden {
		t.Fatalf("operator change: %d", w.Code)
	}
	if w, _ := doAs(t, r, adminSession, "PUT", "/api/v1/settings", body, false); w.Code != http.StatusForbidden {
		t.Fatalf("change without CSRF token: %d", w.Code)
	}
	w, env = doAs(t, r, adminSession, "PUT", "/api/v1/settings", body, true)
	if w.Code != http.StatusOK {
		t.Fatalf("admin change: %d %s", w.Code, w.Body)
	}
	got := decode[settingsBody](t, env)
	if v, inh, o := got.field(t, "monitoring.collect_interval"); v != 120 || inh != 60 || o == nil || *o != 120 {
		t.Fatalf("after: %v %v %v", v, inh, o)
	}
	if _, _, o := got.field(t, "alerts.cpu.warning"); o != nil {
		t.Fatal("a value equal to config.yml must not become an override")
	}
	if got.UpdatedBy != "il-admin" {
		t.Fatalf("updated_by %q", got.UpdatedBy)
	}
	// Applied without a restart: the collector reads the new interval.
	if iv := h.Settings.Current().Monitoring.CollectInterval; iv != 2*time.Minute {
		t.Fatalf("collector interval %s", iv)
	}
}

func TestSettings_RejectsInvalidValuesPerKey(t *testing.T) {
	r, _ := newRouter(t)
	cases := []struct{ name, body, field string }{
		{"below the minimum", `{"overrides":{"monitoring.collect_interval":5}}`, "monitoring.collect_interval"},
		{"collections would overlap", `{"overrides":{"monitoring.collect_interval":25}}`, "monitoring.collect_interval"},
		{"inverted thresholds", `{"overrides":{"alerts.cpu.warning":96}}`, "alerts.cpu.warning"},
		{"startup setting", `{"overrides":{"database.dsn":1}}`, "database.dsn"},
		{"fraction of a second", `{"overrides":{"retention.metrics":3600.5}}`, "retention.metrics"},
		{"no overrides", `{}`, "overrides"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, env := do(t, r, "PUT", "/api/v1/settings", tc.body, true)
			if w.Code != http.StatusBadRequest || len(env.Errors) == 0 || env.Errors[0].Details["field"] != tc.field {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		})
	}
	_, env := do(t, r, "GET", "/api/v1/settings", "", false)
	if v, _, o := decode[settingsBody](t, env).field(t, "monitoring.collect_interval"); v != 60 || o != nil {
		t.Fatal("a rejected change was applied")
	}
}

// null inherits (it must never become 0), and a save based on a version
// someone has since replaced is refused with 409.
func TestSettings_NullInheritsAndStaleSavesAreRefused(t *testing.T) {
	r, _ := newRouter(t)
	w, env := do(t, r, "PUT", "/api/v1/settings", `{"overrides":{"monitoring.collect_interval":120,"alerts.hysteresis":3}}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	read, _ := json.Marshal(decode[settingsBody](t, env).UpdatedAt)
	body := `{"overrides":{"monitoring.collect_interval":null,"alerts.hysteresis":3},"expected_updated_at":` + string(read) + `}`
	w, env = do(t, r, "PUT", "/api/v1/settings", body, true)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	got := decode[settingsBody](t, env)
	if v, _, o := got.field(t, "monitoring.collect_interval"); v != 60 || o != nil {
		t.Fatalf("null did not inherit: %v %v", v, o)
	}
	if _, _, o := got.field(t, "alerts.hysteresis"); o == nil || *o != 3 {
		t.Fatal("the other override was lost")
	}
	w, env = do(t, r, "PUT", "/api/v1/settings", `{"overrides":{},"expected_updated_at":`+string(read)+`}`, true)
	if w.Code != http.StatusConflict || len(env.Errors) == 0 || env.Errors[0].Code != "ERR_SETTINGS_CHANGED" {
		t.Fatalf("stale save: %d %s", w.Code, w.Body)
	}
}

func TestServerSettings_ExceptionsWinOverTheGlobalValue(t *testing.T) {
	var h *handler.Handlers
	r, _ := newRouter(t, func(x *handler.Handlers) { h = x })
	w, env := doAs(t, r, viewerSession, "GET", "/api/v1/servers/7/settings", "", false)
	if w.Code != http.StatusOK {
		t.Fatalf("viewer read: %d %s", w.Code, w.Body)
	}
	for _, f := range decode[settingsBody](t, env).Fields {
		if !strings.HasPrefix(f.Key, "alerts.") {
			t.Fatalf("%s does not accept server exceptions", f.Key)
		}
	}

	body := `{"overrides":{"alerts.disk.warning":70,"alerts.disk.critical":85}}`
	if w, _ := doAs(t, r, viewerSession, "PUT", "/api/v1/servers/7/settings", body, true); w.Code != http.StatusForbidden {
		t.Fatalf("viewer change: %d", w.Code)
	}
	w, env = doAs(t, r, operatorSession, "PUT", "/api/v1/servers/7/settings", body, true)
	if w.Code != http.StatusOK {
		t.Fatalf("operator change: %d %s", w.Code, w.Body)
	}
	if v, inh, o := decode[settingsBody](t, env).field(t, "alerts.disk.warning"); v != 70 || inh != 80 || o == nil {
		t.Fatalf("exception: %v %v %v", v, inh, o)
	}
	snap := h.Settings.Current()
	if snap.For(7).Alerts.Disk != (dm.Threshold{
		Warning:  70,
		Critical: 85,
	}) || snap.For(8).Alerts.Disk.Warning != 80 {
		t.Fatalf("server 7 %+v, server 8 %+v", snap.For(7).Alerts.Disk, snap.For(8).Alerts.Disk)
	}

	for _, tc := range []struct{ body, field string }{
		{`{"overrides":{"alerts.disk.warning":70}}`, "alerts.disk.warning"},
		{`{"overrides":{"monitoring.collect_interval":120}}`, "monitoring.collect_interval"},
	} {
		if w, env := doAs(t, r, operatorSession, "PUT", "/api/v1/servers/7/settings", tc.body, true); w.Code != http.StatusBadRequest ||
			env.Errors[0].Details["field"] != tc.field {
			t.Errorf("%s: %d %s", tc.body, w.Code, w.Body)
		}
	}
	if w, _ := doAs(t, r, operatorSession, "PUT", "/api/v1/servers/8/settings", body, true); w.Code != http.StatusNotFound {
		t.Fatalf("unknown server: %d", w.Code)
	}
	// An empty set removes the exceptions.
	if w, _ := doAs(t, r, operatorSession, "PUT", "/api/v1/servers/7/settings", `{"overrides":{}}`, true); w.Code != http.StatusOK ||
		h.Settings.Current().For(7).Alerts.Disk.Warning != 80 {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
}

func TestPreferences_BelongToTheSignedInUser(t *testing.T) {
	r, _ := newRouter(t)
	type prefs struct{ Values map[string]json.RawMessage }

	w, env := doAs(t, r, adminSession, "PATCH", "/api/v1/account/preferences", `{"values":{"theme":"dark","overview.view":"grid"}}`, true)
	if w.Code != http.StatusOK || len(decode[prefs](t, env).Values) != 2 {
		t.Fatalf("admin save: %d %s", w.Code, w.Body)
	}
	// Another user never sees them, and their own changes stay separate.
	w, env = doAs(t, r, viewerSession, "GET", "/api/v1/account/preferences", "", false)
	if w.Code != http.StatusOK || len(decode[prefs](t, env).Values) != 0 {
		t.Fatalf("viewer read: %d %s", w.Code, w.Body)
	}
	if w, _ := doAs(t, r, viewerSession, "PATCH", "/api/v1/account/preferences", `{"values":{"theme":"light"}}`, true); w.Code != http.StatusOK {
		t.Fatalf("viewer save: %d", w.Code)
	}
	_, env = doAs(t, r, adminSession, "GET", "/api/v1/account/preferences", "", false)
	if v := decode[prefs](t, env).Values; string(v["theme"]) != `"dark"` || string(v["overview.view"]) != `"grid"` {
		t.Fatalf("admin read: %s", env.Data)
	}
	// null removes one key and keeps the others.
	_, env = doAs(t, r, adminSession, "PATCH", "/api/v1/account/preferences", `{"values":{"theme":null}}`, true)
	if v := decode[prefs](t, env).Values; len(v) != 1 || v["theme"] != nil {
		t.Fatalf("after removal: %s", env.Data)
	}

	if w, _ := doAs(t, r, adminSession, "PATCH", "/api/v1/account/preferences", `{"values":{"theme":"x"}}`, false); w.Code != http.StatusForbidden {
		t.Fatalf("without CSRF token: %d", w.Code)
	}
	for _, body := range []string{`{"values":{}}`, `{"values":{"Bad Key":1}}`, `{"values":"dark"}`} {
		if w, _ := doAs(t, r, adminSession, "PATCH", "/api/v1/account/preferences", body, true); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
}

func TestAccess_CatalogExplainsTheSSOMapping(t *testing.T) {
	r, _ := newRouter(t)
	w, env := doAs(t, r, viewerSession, "GET", "/api/v1/access", "", false)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	cat := decode[struct {
		Issuer            string
		RolesClaim        string  `json:"roles_claim"`
		RevalidateSeconds float64 `json:"revalidate_seconds"`
		Profiles          []struct {
			ID          string
			Permissions []string
			SSORoles    []string `json:"sso_roles"`
		}
	}](t, env)
	if cat.Issuer != "https://sso.test" || cat.RolesClaim != "roles" || cat.RevalidateSeconds != 3600 || len(cat.Profiles) != 3 {
		t.Fatalf("catalog %s", env.Data)
	}
	admin := cat.Profiles[2]
	if cat.Profiles[0].ID != "viewer" || cat.Profiles[0].SSORoles[0] != "il-viewer" || admin.ID != "admin" ||
		!strings.Contains(strings.Join(admin.Permissions, ","), "settings:write") {
		t.Fatalf("profiles %s", env.Data)
	}
}
