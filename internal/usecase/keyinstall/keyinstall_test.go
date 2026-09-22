package keyinstall

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// Hand-written doubles: embedded interfaces panic if an unexpected method
// is called.

type serverRepo struct {
	port.ServerRepository
	mu  sync.Mutex
	srv entity.Server
}

func (r *serverRepo) GetByID(_ context.Context, id uint) (*entity.Server, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id != r.srv.ID {
		return nil, errs.ErrNotFound
	}
	c := r.srv
	return &c, nil
}

func (r *serverRepo) Update(_ context.Context, s *entity.Server) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.srv = *s
	return nil
}

type credRepo struct {
	port.CredentialRepository
	byID map[uint]*entity.Credential
}

func (r credRepo) GetByID(_ context.Context, id uint) (*entity.Credential, error) {
	if c, ok := r.byID[id]; ok {
		return c, nil
	}
	return nil, errs.ErrNotFound
}

type installRepo struct {
	port.KeyInstallationRepository
	mu   sync.Mutex
	last []entity.KeyInstallation
}

func (r *installRepo) Upsert(_ context.Context, k *entity.KeyInstallation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = append(r.last, *k)
	return nil
}

type auditRepo struct {
	port.AuditRepository
	mu     sync.Mutex
	events []entity.AuditEvent
}

func (r *auditRepo) Insert(_ context.Context, e *entity.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, *e)
	return nil
}

func (r *auditRepo) last() entity.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.events[len(r.events)-1]
}

type plainEnc struct{}

func (plainEnc) Encrypt(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
func (plainEnc) Decrypt(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }

// fakeSSH simulates authorized_keys of one account.
type fakeSSH struct {
	mu         sync.Mutex
	keys       map[string]bool
	verifyErr  error
	installErr error
	accesses   []port.SSHAuth
	seenKeys   []string // private key content as received, before any wipe
}

func (f *fakeSSH) InstallKey(_ context.Context, _ port.SSHTarget, a port.SSHAuth, k string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accesses = append(f.accesses, a)
	f.seenKeys = append(f.seenKeys, string(a.PrivateKeyPEM))
	if f.installErr != nil {
		return false, f.installErr
	}
	added := !f.keys[k]
	f.keys[k] = true
	return added, nil
}

func (f *fakeSSH) RemoveKey(_ context.Context, _ port.SSHTarget, a port.SSHAuth, k string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accesses = append(f.accesses, a)
	had := f.keys[k]
	delete(f.keys, k)
	return had, nil
}

func (f *fakeSSH) Verify(context.Context, port.SSHTarget, port.SSHAuth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.verifyErr
}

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

type nopPublisher struct{}

func (nopPublisher) Publish(port.Event) {}

type env struct {
	svc      *Service
	ssh      *fakeSSH
	servers  *serverRepo
	installs *installRepo
	audits   *auditRepo
}

const newKey = "ssh-ed25519 AAAANEW managed"

func newEnv(t *testing.T) *env {
	t.Helper()
	oldID := uint(1)
	creds := credRepo{byID: map[uint]*entity.Credential{
		1: {
			BaseModel:           entity.BaseModel{ID: 1},
			Name:                "old",
			PublicKey:           "ssh-ed25519 AAAAOLD",
			EncryptedPrivateKey: []byte("old-pem"),
			Status:              vo.CredentialActive,
		},
		2: {
			BaseModel:           entity.BaseModel{ID: 2},
			Name:                "new",
			PublicKey:           newKey,
			EncryptedPrivateKey: []byte("new-pem"),
			Status:              vo.CredentialActive,
		},
	}}
	srv := entity.Server{
		BaseModel:          entity.BaseModel{ID: 7},
		Name:               "web-01",
		Host:               "10.0.0.7",
		Port:               4412,
		Username:           "monitor",
		CredentialID:       &oldID,
		Credential:         creds.byID[1],
		HostKey:            "ssh-ed25519 AAAAHOST",
		HostKeyFingerprint: "SHA256:x",
		HostKeyStatus:      vo.HostKeyTrusted,
	}
	e := &env{
		ssh:      &fakeSSH{keys: map[string]bool{"ssh-ed25519 AAAAOLD": true}},
		servers:  &serverRepo{srv: srv},
		installs: &installRepo{},
		audits:   &auditRepo{},
	}
	now := func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	e.svc = &Service{
		Servers:     e.servers,
		Credentials: creds,
		Installs:    e.installs,
		Creds: &credential.Service{
			Repo: creds,
			Enc:  plainEnc{},
			Now:  now,
		},
		SSH: e.ssh,
		Audit: &audit.Recorder{
			Repo: e.audits,
			Log:  nopLogger{},
			Now:  now,
		},
		Events:  nopPublisher{},
		Log:     nopLogger{},
		Now:     now,
		Root:    context.Background(),
		Timeout: time.Second,
	}
	return e
}

func (e *env) run(t *testing.T, start func() (*Operation, error)) *Operation {
	t.Helper()
	op, err := start()
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Wait()
	op, err = e.svc.Get(op.ID)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func stepStatus(op *Operation, name string) string {
	for _, s := range op.Steps {
		if s.Name == name {
			return s.Status
		}
	}
	return ""
}

func TestInstall_SucceedsIsIdempotentAndSwitchesMonitoring(t *testing.T) {
	e := newEnv(t)
	pw := Access{Password: "temporary"}
	req := InstallRequest{
		ServerID:         7,
		CredentialID:     2,
		RemoteUser:       "monitor",
		Access:           pw,
		UseForMonitoring: true,
	}
	asAna := userctx.WithActor(context.Background(), userctx.Actor{
		UserID: 4,
		Name:   "Ana",
	})
	op := e.run(t, func() (*Operation, error) { return e.svc.StartInstall(asAna, req) })
	if op.Status != OpSucceeded || stepStatus(op, stepVerify) != StepDone {
		t.Fatalf("op %+v", op)
	}
	if ev := e.audits.last(); ev.Actor != "Ana" || ev.ActorUserID == nil || *ev.ActorUserID != 4 {
		t.Fatalf("background audit event lost the actor: %+v", ev)
	}
	if !e.ssh.keys["ssh-ed25519 AAAAOLD"] {
		t.Fatal("previous access was removed")
	}
	if got := e.servers.srv.CredentialID; got == nil || *got != 2 {
		t.Fatalf("server not switched to the new credential: %v", got)
	}
	if k := e.installs.last[len(e.installs.last)-1]; k.Status != entity.KeyInstalled || k.VerifiedAt == nil {
		t.Fatalf("installation %+v", k)
	}

	// Second run: nothing duplicated.
	op = e.run(t, func() (*Operation, error) { return e.svc.StartInstall(context.Background(), req) })
	if op.Status != OpSucceeded || op.Steps[1].Message != "Public key was already present; nothing duplicated" {
		t.Fatalf("second run %+v", op)
	}
}

func TestInstall_FailedVerifyRollsBackOnlyTheAddedKey(t *testing.T) {
	e := newEnv(t)
	e.ssh.verifyErr = &port.SSHError{
		Category: vo.ErrAuthFailed,
		Err:      errors.New("denied"),
	}
	op := e.run(t, func() (*Operation, error) {
		return e.svc.StartInstall(context.Background(), InstallRequest{
			ServerID:         7,
			CredentialID:     2,
			RemoteUser:       "monitor",
			Access:           Access{Password: "temporary"},
			UseForMonitoring: true,
		})
	})
	if op.Status != OpFailed || stepStatus(op, stepRollbk) != StepDone || stepStatus(op, stepUpdate) != StepSkipped {
		t.Fatalf("op %+v", op)
	}
	if e.ssh.keys[newKey] || !e.ssh.keys["ssh-ed25519 AAAAOLD"] {
		t.Fatalf("keys after rollback %v", e.ssh.keys)
	}
	if *e.servers.srv.CredentialID != 1 {
		t.Fatal("server switched despite the failed verification")
	}
}

func TestInstall_PermissionErrorIsReportedAndSecretsCleared(t *testing.T) {
	e := newEnv(t)
	e.ssh.installErr = port.ErrRemotePermission
	key := []byte("temporary-private-key")
	op := e.run(t, func() (*Operation, error) {
		return e.svc.StartInstall(context.Background(), InstallRequest{
			ServerID:     7,
			CredentialID: 2,
			RemoteUser:   "deploy",
			Access:       Access{PrivateKey: key},
		})
	})
	if op.Status != OpFailed || op.Message == "" || stepStatus(op, stepInstall) != StepFailed {
		t.Fatalf("op %+v", op)
	}
	for _, b := range key {
		if b != 0 {
			t.Fatal("temporary private key not cleared after the operation")
		}
	}
	for _, ev := range e.audits.events {
		if ev.Result != entity.AuditFailure {
			t.Fatalf("audit %+v", ev)
		}
	}
}

func TestStart_RejectsInvalidRequests(t *testing.T) {
	cases := map[string]struct {
		mutate func(*env, *InstallRequest)
		want   error
	}{
		"no access":      {func(_ *env, r *InstallRequest) { r.Access = Access{} }, errs.ErrValidation},
		"bad user":       {func(_ *env, r *InstallRequest) { r.RemoteUser = "a;rm" }, errs.ErrValidation},
		"missing server": {func(_ *env, r *InstallRequest) { r.ServerID = 99 }, errs.ErrValidation},
		"untrusted host": {func(e *env, _ *InstallRequest) { e.servers.srv.HostKeyStatus = vo.HostKeyMismatch }, ErrHostKeyNotTrusted},
		"disabled cred": {func(e *env, _ *InstallRequest) {
			c, _ := e.svc.Credentials.GetByID(context.Background(), 2)
			c.Status = vo.CredentialDisabled
		}, errs.ErrValidation},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			r := InstallRequest{
				ServerID:     7,
				CredentialID: 2,
				RemoteUser:   "monitor",
				Access:       Access{Password: "x"},
			}
			tc.mutate(e, &r)
			if _, err := e.svc.StartInstall(context.Background(), r); !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRemove_RefusesTheMonitoringKeyAndRemovesAnother(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.StartRemove(context.Background(), RemoveRequest{
		ServerID:     7,
		CredentialID: 1,
		RemoteUser:   "monitor",
	}); !errors.Is(err, ErrRemovesOwnAccess) {
		t.Fatalf("err %v", err)
	}
	e.ssh.keys[newKey] = true
	op := e.run(t, func() (*Operation, error) {
		return e.svc.StartRemove(context.Background(), RemoveRequest{
			ServerID:     7,
			CredentialID: 2,
			RemoteUser:   "monitor",
		})
	})
	if op.Status != OpSucceeded || e.ssh.keys[newKey] || !e.ssh.keys["ssh-ed25519 AAAAOLD"] {
		t.Fatalf("op %+v keys %v", op, e.ssh.keys)
	}
	if string(e.ssh.accesses[0].PrivateKeyPEM) != "\x00\x00\x00\x00\x00\x00\x00" {
		t.Fatal("platform key used as access was not cleared")
	}
}

func TestCounts_ReportsTheOperationsKeptInMemory(t *testing.T) {
	e := newEnv(t)
	if c := e.svc.Counts(); c != (port.KeyOperationCounts{}) {
		t.Fatalf("counts before any operation %+v", c)
	}
	ok := InstallRequest{
		ServerID:     7,
		CredentialID: 2,
		RemoteUser:   "monitor",
		Access:       Access{Password: "temporary"},
	}
	e.run(t, func() (*Operation, error) { return e.svc.StartInstall(context.Background(), ok) })
	e.ssh.verifyErr = &port.SSHError{
		Category: vo.ErrAuthFailed,
		Err:      errors.New("denied"),
	}
	e.run(t, func() (*Operation, error) { return e.svc.StartInstall(context.Background(), ok) })
	if c := e.svc.Counts(); c != (port.KeyOperationCounts{
		Succeeded: 1,
		Failed:    1,
	}) {
		t.Fatalf("counts %+v", c)
	}
}
