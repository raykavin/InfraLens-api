package settings

import (
	"context"
	"errors"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/userctx"
)

func defaults() ds.Values {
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
			KeepaliveInterval: 15 * time.Second,
			ConnectionMaxAge:  time.Hour,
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

type memRepo struct {
	mu      sync.Mutex
	global  port.SettingsRecord
	servers map[uint]port.SettingsRecord
	saves   int
}

func (r *memRepo) Global(context.Context) (port.SettingsRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.global, nil
}

func (r *memRepo) SaveGlobal(_ context.Context, rec port.SettingsRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.global, r.saves = rec, r.saves+1
	return nil
}

func (r *memRepo) Servers(context.Context) (map[uint]port.SettingsRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.servers), nil
}

func (r *memRepo) SaveServer(_ context.Context, id uint, rec port.SettingsRecord) error {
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
	r.saves++
	return nil
}

// servers knows server 7 only.
type servers struct{ port.ServerRepository }

func (servers) GetByID(_ context.Context, id uint) (*entity.Server, error) {
	if id == 7 {
		return &entity.Server{
			BaseModel: entity.BaseModel{ID: 7},
			Name:      "web-07",
		}, nil
	}
	return nil, errs.ErrNotFound
}

type auditSpy struct {
	port.AuditRepository
	events []entity.AuditEvent
}

func (a *auditSpy) Insert(_ context.Context, e *entity.AuditEvent) error {
	a.events = append(a.events, *e)
	return nil
}

type eventSpy struct{ events []port.Event }

func (p *eventSpy) Publish(e port.Event) { p.events = append(p.events, e) }

// logSpy records warnings; other logger methods are not expected.
type logSpy struct {
	port.Logger
	warned bool
}

func (l *logSpy) WithError(error) port.Logger { return l }
func (l *logSpy) Warn(...any)                 { l.warned = true }

type env struct {
	repo    *memRepo
	audit   *auditSpy
	events  *eventSpy
	log     *logSpy
	svc     *Service
	changes []ds.Snapshot
}

func newEnv(t *testing.T, repo *memRepo) *env {
	t.Helper()
	e := &env{
		repo:   repo,
		audit:  &auditSpy{},
		events: &eventSpy{},
		log:    &logSpy{},
	}
	now := func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) }
	e.svc = &Service{
		Repo:     repo,
		Servers:  servers{},
		Defaults: defaults(),
		Events:   e.events,
		Log:      e.log,
		Now:      now,
		Audit: &audit.Recorder{
			Repo: e.audit,
			Log:  e.log,
			Now:  now,
		},
		OnChange: func(s ds.Snapshot) { e.changes = append(e.changes, s) },
	}
	if err := e.svc.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

var ana = userctx.WithActor(context.Background(), userctx.Actor{
	UserID: 1,
	Name:   "Ana",
})

func TestUpdateGlobal_AppliesAtOnceAndIsAudited(t *testing.T) {
	e := newEnv(t, &memRepo{})
	v, err := e.svc.UpdateGlobal(ana, ds.Overrides{"monitoring.collect_interval": 120, "alerts.cpu.warning": 85}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.svc.Current().Monitoring.CollectInterval; got != 2*time.Minute {
		t.Fatalf("in effect: %s", got)
	}
	if n := len(e.changes); n != 2 || e.changes[1].Monitoring.CollectInterval != 2*time.Minute {
		t.Fatalf("OnChange calls: %d", n)
	}
	// The value equal to config.yml keeps following the configuration file.
	if o := e.repo.global.Overrides; len(o) != 1 || o["monitoring.collect_interval"] != 120 || e.repo.global.UpdatedBy != "Ana" {
		t.Fatalf("stored %+v", e.repo.global)
	}
	if v.UpdatedBy != "Ana" || v.UpdatedAt == nil {
		t.Fatalf("view %+v", v)
	}
	if len(e.events.events) != 1 || e.events.events[0].Type != port.EventSettingsChanged {
		t.Fatalf("events %+v", e.events.events)
	}
	if len(e.audit.events) != 1 {
		t.Fatalf("audit %+v", e.audit.events)
	}
	a := e.audit.events[0]
	if a.Operation != "settings.update" || a.Result != entity.AuditSuccess || a.Actor != "Ana" ||
		a.Detail != "monitoring.collect_interval: 60 → 120" {
		t.Fatalf("audit %+v", a)
	}
}

func TestUpdateGlobal_RejectsInvalidChangesWithoutApplyingThem(t *testing.T) {
	e := newEnv(t, &memRepo{})
	_, err := e.svc.UpdateGlobal(ana, ds.Overrides{"monitoring.collect_interval": 25}, nil) // timeouts add up to 30s
	var verr *errs.ValidationError
	if !errors.As(err, &verr) || verr.Fields[0].Field != "monitoring.collect_interval" {
		t.Fatalf("err %v", err)
	}
	if e.svc.Current().Monitoring.CollectInterval != time.Minute || e.repo.saves != 0 ||
		len(e.events.events) != 0 || len(e.audit.events) != 0 {
		t.Fatal("a rejected change left a trace")
	}
}

func TestLoad_StoredSettingsSurviveARestart(t *testing.T) {
	repo := &memRepo{}
	e := newEnv(t, repo)
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"monitoring.collect_interval": 120}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateServer(ana, 7, ds.Overrides{"alerts.disk.warning": 70, "alerts.disk.critical": 85}, nil); err != nil {
		t.Fatal(err)
	}
	restarted := newEnv(t, repo).svc.Current()
	if restarted.Monitoring.CollectInterval != 2*time.Minute || restarted.For(7).Alerts.Disk != (dm.Threshold{
		Warning:  70,
		Critical: 85,
	}) {
		t.Fatalf("after restart: %s %+v", restarted.Monitoring.CollectInterval, restarted.For(7).Alerts.Disk)
	}
}

func TestLoad_InvalidStoredSettingsFallBackToTheConfigurationFile(t *testing.T) {
	// Stored when the timeouts were shorter; config.yml changed since.
	e := newEnv(t, &memRepo{global: port.SettingsRecord{Overrides: ds.Overrides{"monitoring.collect_interval": 25}}})
	if e.svc.Current().Values != defaults() || e.svc.Global().Problem == "" || !e.log.warned {
		t.Fatalf("problem %q, warned %v", e.svc.Global().Problem, e.log.warned)
	}
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"monitoring.collect_interval": 90}, nil); err != nil {
		t.Fatal(err)
	}
	if p := e.svc.Global().Problem; p != "" {
		t.Fatalf("saving valid settings must clear the problem: %q", p)
	}
}

func TestUpdateServer_ExceptionBeatsGlobalBeatsDefault(t *testing.T) {
	e := newEnv(t, &memRepo{})
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"alerts.disk.warning": 75}, nil); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.UpdateServer(ana, 7, ds.Overrides{"alerts.disk.warning": 60, "alerts.disk.critical": 70}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range v.Fields {
		if f.Key == "alerts.disk.warning" && (f.Value != 60 || f.Inherited != 75 || f.Override == nil) {
			t.Fatalf("view %+v", f)
		}
	}
	// A later global change reaches every server but not the exception.
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"alerts.disk.warning": 75, "alerts.disk.critical": 95, "alerts.cpu.warning": 70}, nil); err != nil {
		t.Fatal(err)
	}
	s := e.svc.Current()
	if s.For(7).Alerts.Disk != (dm.Threshold{
		Warning:  60,
		Critical: 70,
	}) || s.For(7).Alerts.CPU.Warning != 70 ||
		s.For(8).Alerts.Disk != (dm.Threshold{
			Warning:  75,
			Critical: 95,
		}) {
		t.Fatalf("server 7 %+v, server 8 %+v", s.For(7).Alerts, s.For(8).Alerts.Disk)
	}
	if a := e.audit.events[1]; a.Operation != "server.settings.update" || a.TargetID == nil || *a.TargetID != 7 || a.TargetLabel != "web-07" {
		t.Fatalf("audit %+v", a)
	}
	if ev := e.events.events[1]; ev.Type != port.EventSettingsChanged || ev.ServerID != 7 {
		t.Fatalf("event %+v", ev)
	}

	if _, err := e.svc.UpdateServer(ana, 9, nil, nil); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("unknown server: %v", err)
	}
	if _, err := e.svc.UpdateServer(ana, 7, ds.Overrides{}, nil); err != nil || e.svc.Current().For(7).Alerts.Disk.Warning != 75 {
		t.Fatalf("clear: %v", err)
	}
}

// Two administrators editing at once: a save based on an old version fails
// instead of silently undoing the later one, for global values and exceptions.
func TestUpdate_RefusesToOverwriteALaterSave(t *testing.T) {
	e := newEnv(t, &memRepo{})
	clock := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	e.svc.Now = func() time.Time { clock = clock.Add(time.Second); return clock }

	first, err := e.svc.UpdateGlobal(ana, ds.Overrides{"monitoring.collect_interval": 120}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"monitoring.collect_interval": 180}, first.UpdatedAt); err != nil {
		t.Fatalf("save based on the current version: %v", err)
	}
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"alerts.cpu.warning": 70}, first.UpdatedAt); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale save: %v", err)
	}
	if e.svc.Current().Monitoring.CollectInterval != 3*time.Minute || len(e.repo.global.Overrides) != 1 {
		t.Fatal("the later save was overwritten")
	}

	never := time.Time{}
	srv, err := e.svc.UpdateServer(ana, 7, ds.Overrides{"alerts.disk.warning": 70, "alerts.disk.critical": 85}, &never)
	if err != nil {
		t.Fatalf("first exception, based on none: %v", err)
	}
	if _, err := e.svc.UpdateServer(ana, 7, ds.Overrides{}, &never); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale exception change: %v", err)
	}
	if _, err := e.svc.UpdateServer(ana, 7, ds.Overrides{}, srv.UpdatedAt); err != nil {
		t.Fatal(err)
	}
}

// Exceptions are checked against the hysteresis in effect, not a constant.
func TestUpdateServer_ValidatesAgainstTheGlobalHysteresis(t *testing.T) {
	e := newEnv(t, &memRepo{})
	if _, err := e.svc.UpdateGlobal(ana, ds.Overrides{"alerts.hysteresis": 20}, nil); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.UpdateServer(ana, 7, ds.Overrides{"alerts.disk.warning": 15, "alerts.disk.critical": 85}, nil)
	var v *errs.ValidationError
	if !errors.As(err, &v) || v.Fields[0].Field != "alerts.disk.warning" {
		t.Fatalf("got %v", err)
	}
}
