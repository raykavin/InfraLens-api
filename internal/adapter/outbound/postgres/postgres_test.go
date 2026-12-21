package postgres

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

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/infra/database"
	"github.com/raykavin/infra-lens/internal/port"
)

// openTestDB connects to INFRALENS_TEST_DSN (a disposable PostgreSQL
// database: every table is emptied), applies the migrations and returns a
// clean store. Without the variable the test is skipped.
func openTestDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("INFRALENS_TEST_DSN")
	if dsn == "" {
		t.Skip("INFRALENS_TEST_DSN not set; skipping PostgreSQL integration test")
	}
	_, file, _, _ := runtime.Caller(0)
	m, err := migrate.New(migrate.MigrateConfig{
		DSN:            dsn,
		Dialector:      "postgres",
		MigrationsPath: filepath.Join(filepath.Dir(file), "../../../../migrations"),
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
	err = gdb.Exec(`TRUNCATE notification_attempts, notification_deliveries, notification_rule_users, notification_rule_webhooks,
		notification_rules, notification_outbox, push_subscriptions, webhooks, server_settings, settings_global, user_preferences, disk_io_samples, net_samples, container_policies, container_events, container_samples, containers, docker_statuses,
		key_installations, audit_events, alert_events, alerts, incidents,
		filesystem_samples, collections, server_statuses, servers, credentials, auth_sessions, users RESTART IDENTITY`).Error
	if err != nil {
		t.Fatal(err)
	}
	return New(gdb)
}

func seedServer(t *testing.T, db *DB, name string) *entity.Server {
	t.Helper()
	s := &entity.Server{
		Name:              name,
		Host:              name + ".internal",
		Port:              4412,
		Username:          "monitor",
		Tags:              vo.NormalizeTags([]string{"prod", "web"}),
		MonitoringEnabled: true,
		HostKeyStatus:     vo.HostKeyUnknown,
	}
	if err := (ServerRepository{db}).Create(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestServers_UniqueNameAndSearch(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	repo := ServerRepository{db}
	a := seedServer(t, db, "web-01")
	seedServer(t, db, "db-01")

	dup := &entity.Server{
		Name:     "WEB-01",
		Host:     "x",
		Port:     22,
		Username: "u",
		Tags:     vo.Tags{},
	}
	if err := repo.Create(ctx, dup); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}

	cpu := 91.0
	if err := (StatusRepository{db}).Save(ctx, &entity.ServerStatus{
		ServerID:   a.ID,
		State:      vo.AvailabilityUp,
		CPUPercent: &cpu,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := repo.Search(ctx, port.ServerFilter{Tags: []string{"WEB"}}, pagination.Page{
		Number:  1,
		PerPage: 10,
	},
		[]pagination.Sort{{
			Field:     port.ServerSortCPU,
			Direction: pagination.Desc,
		}})
	if err != nil || res.Total != 2 || res.Data[0].Server.Name != "web-01" || *res.Data[0].Status.CPUPercent != 91 {
		t.Fatalf("search: %v %+v", err, res)
	}
	res, _ = repo.Search(ctx, port.ServerFilter{States: []vo.Availability{vo.AvailabilityPending}}, pagination.Page{}, nil)
	if res.Total != 1 || res.Data[0].Server.Name != "db-01" || res.Data[0].Status != nil {
		t.Fatalf("pending filter: %+v", res)
	}

	now := time.Now().UTC()
	a.ArchivedAt = &now
	if err := repo.Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	if mon, _ := repo.ListMonitored(ctx); len(mon) != 1 {
		t.Fatalf("archived server still monitored: %+v", mon)
	}
}

func TestCredentials_SearchCountsServers(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	repo := CredentialRepository{db}
	c := &entity.Credential{
		Name:                "fleet-key",
		Algorithm:           "ssh-ed25519",
		PublicKey:           "pk",
		Fingerprint:         "SHA256:x",
		Origin:              entity.OriginGenerated,
		Status:              vo.CredentialActive,
		EncryptedPrivateKey: []byte{1},
	}
	if err := repo.Create(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web-01", "web-02"} {
		s := seedServer(t, db, name)
		s.CredentialID = &c.ID
		if err := (ServerRepository{db}).Update(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	res, err := repo.Search(ctx, port.CredentialFilter{Query: "fleet"}, pagination.Page{})
	if err != nil || res.Total != 1 || res.Data[0].ServerCount != 2 {
		t.Fatalf("%v %+v", err, res)
	}
	if err := repo.Delete(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetByID(ctx, c.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("deleted credential still readable: %v", err)
	}
}

func TestAlerts_SearchOpenFirst(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	s := seedServer(t, db, "web-01")
	repo := AlertRepository{db}
	now := time.Now().UTC()
	resolved := &entity.Alert{
		ServerID:   s.ID,
		Kind:       vo.AlertCPU,
		Severity:   vo.SeverityCritical,
		Status:     entity.AlertResolved,
		OpenedAt:   now,
		LastSeenAt: now,
		ResolvedAt: &now,
	}
	open := &entity.Alert{
		ServerID:   s.ID,
		Kind:       vo.AlertDisk,
		Resource:   "/",
		Severity:   vo.SeverityWarning,
		Status:     entity.AlertOpen,
		OpenedAt:   now.Add(-time.Hour),
		LastSeenAt: now,
	}
	for _, a := range []*entity.Alert{resolved, open} {
		if err := repo.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	res, err := repo.Search(ctx, port.AlertFilter{Query: "web"}, pagination.Page{})
	if err != nil || res.Total != 2 || res.Data[0].ID != open.ID || res.Data[0].Server == nil {
		t.Fatalf("%v %+v", err, res)
	}
	counts, err := repo.CountOpen(ctx)
	if err != nil || counts.Warning != 1 || counts.Critical != 0 {
		t.Fatalf("%v %+v", err, counts)
	}
	o, err := (OverviewReader{db}).Overview(ctx)
	if err != nil || o.Servers != 1 || o.ByState["pending"] != 1 || o.Alerts.Warning != 1 {
		t.Fatalf("overview %v %+v", err, o)
	}
}

func TestAlerts_SearchSeverityThenDuration(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	s := seedServer(t, db, "web-01")
	repo := AlertRepository{db}
	now := time.Now().UTC()
	mk := func(kind vo.AlertKind, sev vo.Severity, age time.Duration) *entity.Alert {
		a := &entity.Alert{
			ServerID:   s.ID,
			Kind:       kind,
			Severity:   sev,
			Status:     entity.AlertOpen,
			OpenedAt:   now.Add(-age),
			LastSeenAt: now,
		}
		if err := repo.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	newWarn := mk(vo.AlertCPU, vo.SeverityWarning, time.Minute)
	oldWarn := mk(vo.AlertMemory, vo.SeverityWarning, time.Hour)
	crit := mk(vo.AlertSwap, vo.SeverityCritical, time.Minute)
	res, err := repo.Search(ctx, port.AlertFilter{}, pagination.Page{})
	if err != nil || res.Total != 3 {
		t.Fatalf("%v %+v", err, res)
	}
	if got := []uint{res.Data[0].ID, res.Data[1].ID, res.Data[2].ID}; got[0] != crit.ID || got[1] != oldWarn.ID || got[2] != newWarn.ID {
		t.Fatalf("order %v, want critical, oldest warning, newest warning", got)
	}
}

func TestStatus_GetDefaultsToPending(t *testing.T) {
	db := openTestDB(t)
	st, err := (StatusRepository{db}).Get(context.Background(), 999)
	if err != nil || st.State != vo.AvailabilityPending {
		t.Fatalf("%v %+v", err, st)
	}
}

func TestOpenIncidentIsUniquePerServer(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	s := seedServer(t, db, "web-01")
	repo := IncidentRepository{db}
	now := time.Now().UTC()
	inc := func() *entity.Incident {
		return &entity.Incident{
			ServerID:       s.ID,
			Status:         entity.IncidentOpen,
			Cause:          vo.ErrTimeout,
			FirstFailureAt: now,
			ConfirmedAt:    now,
		}
	}
	if err := repo.Create(ctx, inc()); err != nil {
		t.Fatal(err)
	}
	if err := repo.Create(ctx, inc()); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("second open incident: %v", err)
	}
}

func TestHistory_AggregatesBucketsWithGaps(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	s := seedServer(t, db, "web-01")
	repo := CollectionRepository{db}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	add := func(min int, cpu *float64, result vo.CollectionResult) {
		at := base.Add(time.Duration(min) * time.Minute)
		c := &entity.Collection{
			ServerID:   s.ID,
			StartedAt:  at,
			FinishedAt: at,
			Result:     result,
			CPUPercent: cpu,
			Missing:    vo.Tags{},
			Filesystems: []entity.FilesystemSample{{
				ServerID:    s.ID,
				CollectedAt: at,
				Device:      "/dev/sda1",
				MountPoint:  "/",
				FSType:      "ext4",
				UsedPercent: 50,
			}},
		}
		if err := repo.Insert(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	v := func(f float64) *float64 { return &f }
	add(0, v(10), vo.ResultSuccess)
	add(1, v(30), vo.ResultSuccess)
	add(2, nil, vo.ResultFailure)
	add(10, v(50), vo.ResultSuccess) // minutes 5-9: no data

	buckets, err := repo.History(ctx, s.ID, base, base.Add(15*time.Minute), 5*time.Minute)
	if err != nil || len(buckets) != 2 {
		t.Fatalf("%v %+v", err, buckets)
	}
	b := buckets[0]
	if b.Attempts != 3 || b.Failures != 1 || *b.CPUAvg != 20 || *b.CPUMax != 30 {
		t.Fatalf("bucket %+v", b)
	}
	if !buckets[1].Start.Equal(base.Add(10 * time.Minute)) {
		t.Fatalf("second bucket starts at %s", buckets[1].Start)
	}
	fs, err := repo.FilesystemHistory(ctx, s.ID, base, base.Add(15*time.Minute), 5*time.Minute)
	if err != nil || len(fs) != 2 || *fs[0].UsedMax != 50 {
		t.Fatalf("%v %+v", err, fs)
	}

	n, err := repo.DeleteBefore(ctx, base.Add(5*time.Minute))
	if err != nil || n != 3 {
		t.Fatalf("retention: %v %d", err, n)
	}
	if left, _ := repo.AttemptTimes(ctx, s.ID, base, base.Add(time.Hour)); len(left) != 1 {
		t.Fatalf("left %v", left)
	}
}

func TestRetention_KeepsOpenIncidentsAndAlerts(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	s := seedServer(t, db, "web-01")
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	incidents, alerts := IncidentRepository{db}, AlertRepository{db}

	open := &entity.Incident{
		ServerID:       s.ID,
		Status:         entity.IncidentOpen,
		Cause:          vo.ErrTimeout,
		FirstFailureAt: old,
		ConfirmedAt:    old,
	}
	resolved := &entity.Incident{
		ServerID:       s.ID,
		Status:         entity.IncidentResolved,
		Cause:          vo.ErrTimeout,
		FirstFailureAt: old,
		ConfirmedAt:    old,
		EndedAt:        &old,
	}
	for _, i := range []*entity.Incident{open, resolved} {
		if err := incidents.Create(ctx, i); err != nil {
			t.Fatal(err)
		}
	}
	openAlert := &entity.Alert{
		ServerID:   s.ID,
		Kind:       vo.AlertDisk,
		Resource:   "/",
		Severity:   vo.SeverityWarning,
		Status:     entity.AlertOpen,
		OpenedAt:   old,
		LastSeenAt: old,
	}
	oldAlert := &entity.Alert{
		ServerID:   s.ID,
		Kind:       vo.AlertCPU,
		Severity:   vo.SeverityWarning,
		Status:     entity.AlertResolved,
		OpenedAt:   old,
		LastSeenAt: old,
		ResolvedAt: &old,
	}
	for _, a := range []*entity.Alert{openAlert, oldAlert} {
		if err := alerts.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := alerts.AddEvent(ctx, &entity.AlertEvent{
			AlertID:    a.ID,
			Event:      entity.AlertEventOpened,
			Severity:   a.Severity,
			OccurredAt: old,
		}); err != nil {
			t.Fatal(err)
		}
	}

	cutoff := time.Now().UTC()
	if n, err := incidents.DeleteResolvedBefore(ctx, cutoff); err != nil || n != 1 {
		t.Fatalf("incidents: %v %d", err, n)
	}
	if n, err := alerts.DeleteResolvedBefore(ctx, cutoff); err != nil || n != 1 {
		t.Fatalf("alerts: %v %d", err, n)
	}
	if _, err := incidents.GetOpen(ctx, s.ID); err != nil {
		t.Fatalf("open incident removed: %v", err)
	}
	if open, _ := alerts.ListOpen(ctx, s.ID); len(open) != 1 {
		t.Fatalf("open alert removed: %+v", open)
	}
}

func TestTransactionRollsBack(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := db.RunInTransaction(ctx, func(txCtx context.Context) error {
		s := &entity.Server{
			Name:     "tx-01",
			Host:     "h",
			Port:     22,
			Username: "u",
			Tags:     vo.Tags{},
		}
		if err := (ServerRepository{db}).Create(txCtx, s); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	res, _ := (ServerRepository{db}).Search(ctx, port.ServerFilter{Query: "tx-01"}, pagination.Page{}, nil)
	if res.Total != 0 {
		t.Fatal("transaction was not rolled back")
	}
}
