package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/infra/database"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
)

// Integration tests against a disposable PostgreSQL (INFRALENS_TEST_DSN);
// SSH is replaced by hand-written doubles, never a real server.

type fakeSSH struct {
	port.KeyInstaller
	calls     atomic.Int32
	verifyErr error
	presented port.HostKeyInfo
}

func (f *fakeSSH) Verify(context.Context, port.SSHTarget, port.SSHAuth) error {
	f.calls.Add(1)
	return f.verifyErr
}

func (f *fakeSSH) ScanHostKey(context.Context, string, int) (port.HostKeyInfo, error) {
	f.calls.Add(1)
	return f.presented, nil
}

type plainEnc struct{}

func (plainEnc) Encrypt(b []byte) ([]byte, error) { return b, nil }
func (plainEnc) Decrypt(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }

type nopPublisher struct{}

func (nopPublisher) Publish(port.Event) {}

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

type env struct {
	svc    *Service
	ssh    *fakeSSH
	credID uint
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("INFRALENS_TEST_DSN")
	if dsn == "" {
		t.Skip("INFRALENS_TEST_DSN not set; skipping PostgreSQL integration test")
	}
	_, file, _, _ := runtime.Caller(0)
	if err := database.MigrateSQL(context.Background(), dsn, "postgres", filepath.Join(filepath.Dir(file), "../../../migrations")); err != nil {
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
	cred := &entity.Credential{
		Name:                "main",
		Algorithm:           "ssh-ed25519",
		PublicKey:           "ssh-ed25519 AAAA",
		Fingerprint:         "SHA256:c",
		Origin:              entity.OriginGenerated,
		Status:              vo.CredentialActive,
		EncryptedPrivateKey: []byte("pem"),
	}
	if err := (postgres.CredentialRepository{DB: db}).Create(context.Background(), cred); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Now().UTC() }
	rec := &audit.Recorder{
		Repo: postgres.AuditRepository{DB: db},
		Log:  nopLogger{},
		Now:  now,
	}
	ssh := &fakeSSH{}
	creds := &credential.Service{
		Repo: postgres.CredentialRepository{DB: db},
		Enc:  plainEnc{},
		Now:  now,
	}
	return &env{
		ssh:    ssh,
		credID: cred.ID,
		svc: &Service{
			Servers:     postgres.ServerRepository{DB: db},
			Statuses:    postgres.StatusRepository{DB: db},
			Credentials: postgres.CredentialRepository{DB: db},
			Incidents:   postgres.IncidentRepository{DB: db},
			Alerts:      postgres.AlertRepository{DB: db},
			Collections: postgres.CollectionRepository{DB: db},
			Installs:    postgres.KeyInstallationRepository{DB: db},
			Docker:      postgres.DockerStatusRepository{DB: db},
			Containers:  postgres.ContainerRepository{DB: db},
			Scanner:     ssh,
			SSH:         ssh,
			Creds:       creds,
			Evaluator:   dm.NewEvaluator(2),
			Tx:          db,
			Audit:       rec,
			Events:      nopPublisher{},
			Log:         nopLogger{},
			Now:         now,
			Settings:    ds.NewSnapshot(ds.Values{Monitoring: ds.Monitoring{CollectInterval: time.Minute}}, nil),
		},
	}
}

func (e *env) input() Input {
	return Input{
		Name:              "web-01",
		Host:              "web-01.internal",
		Username:          "monitor",
		CredentialID:      &e.credID,
		Tags:              []string{"Prod", "prod", "db"},
		MonitoringEnabled: true,
	}
}

func TestCreate_DefaultsAndValidation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	srv, err := e.svc.Create(ctx, e.input())
	if err != nil {
		t.Fatal(err)
	}
	if srv.Port != entity.DefaultSSHPort || len(srv.Tags) != 2 || srv.HostKeyStatus != vo.HostKeyUnknown || srv.Credential == nil {
		t.Fatalf("%+v", srv)
	}
	if st, _ := e.svc.Statuses.Get(ctx, srv.ID); st.State != vo.AvailabilityPending {
		t.Fatalf("state %s", st.State)
	}
	if _, err := e.svc.Create(ctx, e.input()); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}

	bad := uint(999)
	for field, mutate := range map[string]func(*Input){
		"host":          func(in *Input) { in.Host = "bad host;rm -rf" },
		"username":      func(in *Input) { in.Username = "root;id" },
		"port":          func(in *Input) { in.Port = 70000 },
		"credential_id": func(in *Input) { in.CredentialID = &bad },
		"tags":          func(in *Input) { in.Tags = []string{"has space"} },
	} {
		in := e.input()
		in.Name = "other-" + field
		mutate(&in)
		var v *errs.ValidationError
		if _, err := e.svc.Create(ctx, in); !errors.As(err, &v) || v.Fields[0].Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
	if e.ssh.calls.Load() != 0 {
		t.Fatal("registering a server must not connect to it")
	}
}

func TestHostKey_ConfirmThenBlockMismatch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	srv, _ := e.svc.Create(ctx, e.input())

	e.ssh.presented = port.HostKeyInfo{
		Key:         "ssh-ed25519 HOSTA",
		Fingerprint: "SHA256:A",
		Algorithm:   "ssh-ed25519",
	}
	check, err := e.svc.ScanHostKey(ctx, srv.ID)
	if err != nil || check.Status != vo.HostKeyUnknown {
		t.Fatalf("%v %+v", err, check)
	}
	if _, err := e.svc.TrustHostKey(ctx, srv.ID, "SHA256:other"); !errors.Is(err, ErrHostKeyPending) {
		t.Fatalf("wrong fingerprint accepted: %v", err)
	}
	got, err := e.svc.TrustHostKey(ctx, srv.ID, "SHA256:A")
	if err != nil || got.HostKeyStatus != vo.HostKeyTrusted || got.HostKey != "ssh-ed25519 HOSTA" || got.PendingHostKey != "" {
		t.Fatalf("%v %+v", err, got)
	}

	// The server later presents another key: blocked until reviewed.
	e.ssh.verifyErr = &port.HostKeyError{
		Status: vo.HostKeyMismatch,
		Presented: port.HostKeyInfo{
			Key:         "ssh-ed25519 HOSTB",
			Fingerprint: "SHA256:B",
		},
	}
	res, err := e.svc.TestConnection(ctx, srv.ID)
	if err != nil || res.OK || res.Category != vo.ErrHostKeyMismatch || res.PresentedFingerprint != "SHA256:B" {
		t.Fatalf("%v %+v", err, res)
	}
	stored, _ := e.svc.Servers.GetByID(ctx, srv.ID)
	if stored.HostKeyStatus != vo.HostKeyMismatch || stored.HostKey != "ssh-ed25519 HOSTA" || stored.PendingHostKeyFingerprint != "SHA256:B" {
		t.Fatalf("mismatch not recorded or trusted key replaced: %+v", stored)
	}

	// Changing the address requires confirming the identity again.
	in := e.input()
	in.Port = 2222
	upd, err := e.svc.Update(ctx, srv.ID, in)
	if err != nil || upd.HostKey != "" || upd.HostKeyStatus != vo.HostKeyUnknown {
		t.Fatalf("%v %+v", err, upd)
	}
}

func TestDisableMonitoring_ClosesIncidentAndAlertsKeepsHistory(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	srv, _ := e.svc.Create(ctx, e.input())
	now := time.Now().UTC()
	inc := &entity.Incident{
		ServerID:       srv.ID,
		Status:         entity.IncidentOpen,
		Cause:          vo.ErrTimeout,
		FirstFailureAt: now.Add(-5 * time.Minute),
		ConfirmedAt:    now.Add(-3 * time.Minute),
		FailureCount:   4,
	}
	if err := e.svc.Incidents.Create(ctx, inc); err != nil {
		t.Fatal(err)
	}
	alert := &entity.Alert{
		ServerID:   srv.ID,
		Kind:       vo.AlertUnavailable,
		Severity:   vo.SeverityCritical,
		Status:     entity.AlertOpen,
		OpenedAt:   now,
		LastSeenAt: now,
	}
	if err := e.svc.Alerts.Create(ctx, alert); err != nil {
		t.Fatal(err)
	}

	got, err := e.svc.SetMonitoring(ctx, srv.ID, false)
	if err != nil || got.MonitoringEnabled {
		t.Fatalf("%v %+v", err, got)
	}
	if st, _ := e.svc.Statuses.Get(ctx, srv.ID); st.State != vo.AvailabilityDisabled || st.OpenIncidentID != nil {
		t.Fatalf("status %+v", st)
	}
	incs, _ := e.svc.Incidents.Search(ctx, port.IncidentFilter{}, pagination.Page{})
	if incs.Total != 1 || incs.Data[0].Status != entity.IncidentResolved || incs.Data[0].Resolution != entity.ResolutionMonitoringStopped {
		t.Fatalf("incident %+v", incs.Data)
	}
	if open, _ := e.svc.Alerts.ListOpen(ctx, srv.ID); len(open) != 0 {
		t.Fatal("alert left open")
	}
	if a, _ := e.svc.Alerts.GetByID(ctx, alert.ID); a.Resolution != entity.ResolutionMonitoringStopped {
		t.Fatalf("alert %+v", a)
	}

	if _, err := e.svc.SetMonitoring(ctx, srv.ID, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.Statuses.Get(ctx, srv.ID); st.State != vo.AvailabilityPending {
		t.Fatalf("re-enabled state %s", st.State)
	}
	if _, err := e.svc.Get(ctx, srv.ID); err != nil || e.ssh.calls.Load() != 0 {
		t.Fatalf("reading the server page must not connect: %v calls=%d", err, e.ssh.calls.Load())
	}
}

func TestSetDocker_DisablingClosesOnlyDockerAlerts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	srv, _ := e.svc.Create(ctx, e.input())
	got, err := e.svc.SetDocker(ctx, srv.ID, true)
	if err != nil || !got.DockerEnabled || !got.IsDockerMonitored() {
		t.Fatalf("%v %+v", err, got)
	}
	if st, _ := e.svc.Docker.Get(ctx, srv.ID); st.State != entity.DockerPending {
		t.Fatalf("docker state %s", st.State)
	}
	now := time.Now().UTC()
	host := &entity.Alert{
		ServerID:   srv.ID,
		Kind:       vo.AlertDisk,
		Resource:   "/",
		Severity:   vo.SeverityWarning,
		Status:     entity.AlertOpen,
		OpenedAt:   now,
		LastSeenAt: now,
	}
	ctr := &entity.Alert{
		ServerID:   srv.ID,
		Kind:       vo.AlertContainerStopped,
		Resource:   "name:db",
		Severity:   vo.SeverityCritical,
		Status:     entity.AlertOpen,
		OpenedAt:   now,
		LastSeenAt: now,
	}
	for _, a := range []*entity.Alert{host, ctr} {
		if err := e.svc.Alerts.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.SetDocker(ctx, srv.ID, false); err != nil {
		t.Fatal(err)
	}
	open, _ := e.svc.Alerts.ListOpen(ctx, srv.ID)
	if len(open) != 1 || open[0].Kind != vo.AlertDisk {
		t.Fatalf("open alerts %+v", open)
	}
	if a, _ := e.svc.Alerts.GetByID(ctx, ctr.ID); a.Resolution != entity.ResolutionMonitoringStopped {
		t.Fatalf("container alert %+v", a)
	}
	if _, err := e.svc.SetDocker(ctx, 999, true); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("missing server: %v", err)
	}
	if e.ssh.calls.Load() != 0 {
		t.Fatal("toggling Docker must not connect to the server")
	}
}
