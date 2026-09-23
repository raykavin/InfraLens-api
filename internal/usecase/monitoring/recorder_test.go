package monitoring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/raykavin/gobox/database/migrate"
	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/infra/database"
	"github.com/raykavin/infra-lens/internal/port"
)

// recorderEnv wires a Recorder to a disposable PostgreSQL database
// (INFRALENS_TEST_DSN); the test is skipped without it.
type recorderEnv struct {
	db       *postgres.DB
	serverID uint
	newRec   func() *Recorder
}

func newRecorderEnv(t *testing.T) *recorderEnv {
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
	if err := gdb.Exec(`TRUNCATE notification_outbox, server_settings, settings_global, user_preferences, disk_io_samples, net_samples, container_policies, container_events, container_samples, containers, docker_statuses,
		key_installations, audit_events, alert_events, alerts, incidents,
		filesystem_samples, collections, server_statuses, servers, credentials RESTART IDENTITY`).Error; err != nil {
		t.Fatal(err)
	}
	db := postgres.New(gdb)
	srv := &entity.Server{
		Name:              "web-01",
		Host:              "web-01",
		Port:              4412,
		Username:          "monitor",
		Tags:              vo.Tags{},
		MonitoringEnabled: true,
		HostKeyStatus:     vo.HostKeyTrusted,
	}
	if err := (postgres.ServerRepository{DB: db}).Create(context.Background(), srv); err != nil {
		t.Fatal(err)
	}
	env := &recorderEnv{
		db:       db,
		serverID: srv.ID,
	}
	env.newRec = func() *Recorder {
		return &Recorder{
			Statuses:     postgres.StatusRepository{DB: db},
			Collections:  postgres.CollectionRepository{DB: db},
			Incidents:    postgres.IncidentRepository{DB: db},
			Alerts:       postgres.AlertRepository{DB: db},
			Tx:           db,
			Evaluator:    dm.NewEvaluator(2),
			Events:       nopPublisher{},
			Settings:     testSettings,
			ExcludeTypes: []string{"tmpfs"},
		}
	}
	return env
}

// testSettings are the operational settings of the recorder scenarios.
var testSettings = ds.NewSnapshot(ds.Values{
	Monitoring: ds.Monitoring{
		CollectInterval:   time.Minute,
		ConfirmFailures:   3,
		RecoverySuccesses: 2,
	},
	Alerts: ds.Alerts{
		CPU: dm.Threshold{
			Warning:  80,
			Critical: 95,
		},
		Memory: dm.Threshold{
			Warning:  85,
			Critical: 95,
		},
		Swap: dm.Threshold{
			Warning:  50,
			Critical: 80,
		},
		Disk: dm.Threshold{
			Warning:  80,
			Critical: 90,
		},
		Inodes: dm.Threshold{
			Warning:  80,
			Critical: 90,
		},
		Hysteresis:         5,
		PartialCollections: 3,
	},
	Docker: ds.Docker{
		CollectInterval: time.Minute,
		ConfirmFailures: 3,
		Alerts: ds.DockerAlerts{
			CPU: dm.Threshold{
				Warning:  80,
				Critical: 95,
			},
			Memory: dm.Threshold{
				Warning:  85,
				Critical: 95,
			},
			Restarts: dm.Threshold{
				Warning:  3,
				Critical: 10,
			},
			RestartWindow: 15 * time.Minute,
			Unhealthy:     true,
		},
	},
}, nil)

var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

func snapshot(cpuTotal, cpuIdle uint64, diskUsed int64) dm.Snapshot {
	boot := int64(1000)
	return dm.Snapshot{
		CPU: &dm.CPUCounters{
			Total: cpuTotal,
			Idle:  cpuIdle,
		},
		BootTime: &boot,
		CPUCount: dm.Ptr(2),
		Load:     &[3]float64{0.5, 0.4, 0.3},
		Memory: &dm.Memory{
			Total:     1000,
			Available: 600,
		},
		Swap: &dm.Swap{Total: 0},
		Filesystems: []dm.Filesystem{
			{
				Device:     "/dev/sda1",
				MountPoint: "/",
				FSType:     "ext4",
				UsedBytes:  diskUsed,
				AvailBytes: 100 - diskUsed,
			},
			{
				Device:     "tmpfs",
				MountPoint: "/run",
				FSType:     "tmpfs",
				UsedBytes:  1,
				AvailBytes: 99,
			},
		},
		System: dm.SystemInfo{
			Hostname:     "web-01",
			OSName:       "Debian",
			Kernel:       "6.12",
			Architecture: "x86_64",
		},
	}
}

func (e *recorderEnv) record(t *testing.T, r *Recorder, min int, s dm.Snapshot, err error) {
	t.Helper()
	if rerr := r.Record(context.Background(), Attempt{
		ServerID:   e.serverID,
		StartedAt:  at(min),
		FinishedAt: at(min).Add(time.Second),
		Snapshot:   s,
		Err:        err,
	}); rerr != nil {
		t.Fatal(rerr)
	}
}

func (e *recorderEnv) status(t *testing.T) *entity.ServerStatus {
	t.Helper()
	st, err := (postgres.StatusRepository{DB: e.db}).Get(context.Background(), e.serverID)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (e *recorderEnv) openAlerts(t *testing.T) map[vo.AlertKind]entity.Alert {
	t.Helper()
	list, err := (postgres.AlertRepository{DB: e.db}).ListOpen(context.Background(), e.serverID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[vo.AlertKind]entity.Alert{}
	for _, a := range list {
		out[a.Kind] = a
	}
	return out
}

func TestRecorder_MetricsStatusAndResourceAlerts(t *testing.T) {
	e := newRecorderEnv(t)
	r := e.newRec()

	e.record(t, r, 0, snapshot(1000, 800, 95), nil)
	st := e.status(t)
	if st.State != vo.AvailabilityUp || st.CPUPercent != nil || *st.DiskMaxPercent != 95 || st.Hostname != "web-01" {
		t.Fatalf("first sample: %+v", st)
	}
	if len(e.openAlerts(t)) != 0 {
		t.Fatal("alert opened on the first breaching sample")
	}

	e.record(t, r, 1, snapshot(1200, 900, 95), nil)
	st = e.status(t)
	if st.CPUPercent == nil || *st.CPUPercent != 50 || *st.MemoryPercent != 40 {
		t.Fatalf("second sample: cpu=%v mem=%v", st.CPUPercent, st.MemoryPercent)
	}
	disk, ok := e.openAlerts(t)[vo.AlertDisk]
	if !ok || disk.Severity != vo.SeverityCritical || disk.Resource != "/" || disk.Value != 95 || disk.Threshold != 90 {
		t.Fatalf("disk alert: %+v", disk)
	}
	recent, _ := (postgres.CollectionRepository{DB: e.db}).LatestFilesystems(context.Background(), e.serverID)
	if len(recent) != 1 {
		t.Fatalf("tmpfs not filtered: %+v", recent)
	}

	// Drops below warning - hysteresis for two samples: resolved.
	e.record(t, r, 2, snapshot(1400, 1000, 50), nil)
	e.record(t, r, 3, snapshot(1600, 1100, 50), nil)
	if _, ok := e.openAlerts(t)[vo.AlertDisk]; ok {
		t.Fatal("disk alert not resolved")
	}
	events, _ := (postgres.AlertRepository{DB: e.db}).Events(context.Background(), disk.ID)
	if len(events) != 2 || events[0].Event != entity.AlertEventOpened || events[1].Event != entity.AlertEventResolved {
		t.Fatalf("events %+v", events)
	}
}

func TestRecorder_IncidentLifecycleSurvivesRestart(t *testing.T) {
	e := newRecorderEnv(t)
	r := e.newRec()
	timeout := &port.SSHError{
		Category: vo.ErrTimeout,
		Err:      errors.New("i/o timeout"),
	}

	e.record(t, r, 0, snapshot(1000, 800, 10), nil)
	e.record(t, r, 1, dm.Snapshot{}, timeout)
	e.record(t, r, 2, dm.Snapshot{}, timeout)
	if st := e.status(t); st.OpenIncidentID != nil || st.State != vo.AvailabilityUp {
		t.Fatalf("confirmed too early: %+v", st)
	}
	e.record(t, r, 3, dm.Snapshot{}, timeout)
	st := e.status(t)
	if st.OpenIncidentID == nil || st.State != vo.AvailabilityUnreachable {
		t.Fatalf("not confirmed: %+v", st)
	}
	if a, ok := e.openAlerts(t)[vo.AlertUnavailable]; !ok || a.Severity != vo.SeverityCritical {
		t.Fatal("unavailability alert not opened")
	}
	// The last valid sample is preserved.
	if st.LastSampleAt == nil || !st.LastSampleAt.Equal(at(0)) || *st.DiskMaxPercent != 10 {
		t.Fatalf("last sample lost: %+v", st)
	}

	// Restart: a new Recorder must continue the same incident.
	r = e.newRec()
	e.record(t, r, 4, dm.Snapshot{}, timeout)
	e.record(t, r, 5, snapshot(1200, 900, 10), nil)
	e.record(t, r, 6, snapshot(1400, 1000, 10), nil)

	res, err := (postgres.IncidentRepository{DB: e.db}).Search(context.Background(), port.IncidentFilter{}, pagination.Page{})
	if err != nil || res.Total != 1 {
		t.Fatalf("incidents %v %+v", err, res)
	}
	inc := res.Data[0]
	if inc.Status != entity.IncidentResolved || inc.FailureCount != 4 || inc.Cause != vo.ErrTimeout ||
		!inc.FirstFailureAt.Equal(at(1)) || !inc.ConfirmedAt.Equal(at(3)) || !inc.EndedAt.Equal(at(5)) ||
		inc.LastSuccessAt == nil || !inc.LastSuccessAt.Equal(at(0)) {
		t.Fatalf("incident %+v", inc)
	}
	if inc.Duration(time.Now()) != 4*time.Minute {
		t.Fatalf("duration %s", inc.Duration(time.Now()))
	}
	if st := e.status(t); st.State != vo.AvailabilityUp || st.OpenIncidentID != nil {
		t.Fatalf("not recovered: %+v", st)
	}
	if _, ok := e.openAlerts(t)[vo.AlertUnavailable]; ok {
		t.Fatal("unavailability alert not resolved")
	}
}

func TestRecorder_PartialCollections(t *testing.T) {
	e := newRecorderEnv(t)
	r := e.newRec()
	partial := snapshot(1000, 800, 10)
	partial.Filesystems = nil
	partial.Missing = []string{dm.GroupFilesystems}
	e.record(t, r, 0, snapshot(1000, 800, 10), nil)
	for i := 1; i <= 3; i++ {
		e.record(t, r, i, partial, nil)
	}
	st := e.status(t)
	if st.State != vo.AvailabilityDegraded || *st.DiskMaxPercent != 10 {
		t.Fatalf("partial: %+v", st)
	}
	if _, ok := e.openAlerts(t)[vo.AlertCollectionFailure]; !ok {
		t.Fatal("collection failure alert not opened")
	}
	cols, _ := (postgres.CollectionRepository{DB: e.db}).Recent(context.Background(), e.serverID, 1)
	if cols[0].Result != vo.ResultPartial || len(cols[0].Missing) != 1 {
		t.Fatalf("collection %+v", cols[0])
	}
}
