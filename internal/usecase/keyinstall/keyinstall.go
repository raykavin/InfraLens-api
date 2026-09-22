package keyinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// Errors returned before an operation starts.
var (
	ErrHostKeyNotTrusted = errors.New("the server identity is not confirmed; check and trust its host key first")
	ErrRemovesOwnAccess  = errors.New("this key is the one the platform uses to reach the server; associate another credential first")
	ErrOperationNotFound = errors.New("operation not found or expired")
)

// Service runs key operations.
type Service struct {
	Servers     port.ServerRepository
	Credentials port.CredentialRepository
	Installs    port.KeyInstallationRepository
	Creds       *credential.Service
	SSH         port.KeyInstaller
	Audit       *audit.Recorder
	Events      port.EventPublisher
	Log         port.Logger
	Now         func() time.Time
	// Root is the application context: shutdown cancels operations.
	Root context.Context
	// Timeout bounds one whole operation.
	Timeout time.Duration

	mu  sync.Mutex
	ops map[string]*Operation
	wg  sync.WaitGroup
}

// Access is a temporary credential for the initial access. It is cleared
// when the operation ends.
type Access struct {
	Password   string
	PrivateKey []byte
	Passphrase []byte
}

func (a Access) empty() bool { return a.Password == "" && len(a.PrivateKey) == 0 }

func (a *Access) clear() {
	clear(a.PrivateKey)
	clear(a.Passphrase)
	a.Password = ""
}

func (a Access) auth() port.SSHAuth {
	return port.SSHAuth{
		Password:      a.Password,
		PrivateKeyPEM: a.PrivateKey,
		Passphrase:    a.Passphrase,
	}
}

// Operation kinds, statuses and step statuses.
const (
	KindInstall = "install"
	KindRemove  = "remove"

	OpRunning   = "running"
	OpSucceeded = "succeeded"
	OpFailed    = "failed"

	StepPending = "pending"
	StepRunning = "running"
	StepDone    = "done"
	StepFailed  = "failed"
	StepSkipped = "skipped"
)

// Step is one stage of an operation.
type Step struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// Operation is the progress of a key operation. It never holds secrets.
type Operation struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	ServerID     uint       `json:"server_id"`
	ServerName   string     `json:"server_name"`
	CredentialID uint       `json:"credential_id"`
	RemoteUser   string     `json:"remote_user"`
	Status       string     `json:"status"`
	Message      string     `json:"message,omitempty"`
	Steps        []Step     `json:"steps"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

var usernameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)

const keepFinished = 30 * time.Minute

// Get returns a copy of an operation.
func (s *Service) Get(id string) (*Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, ok := s.ops[id]
	if !ok {
		return nil, ErrOperationNotFound
	}
	c := *op
	c.Steps = slices.Clone(op.Steps)
	return &c, nil
}

// Wait blocks until running operations end (used on shutdown and tests).
func (s *Service) Wait() { s.wg.Wait() }

// Counts counts the operations kept in memory: the running ones and the
// ones finished in the last 30 minutes. The operations view reads it.
func (s *Service) Counts() port.KeyOperationCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	var c port.KeyOperationCounts
	now := s.Now()
	for _, op := range s.ops {
		switch {
		case op.Status == OpRunning:
			c.Running++
		case op.FinishedAt != nil && now.Sub(*op.FinishedAt) > keepFinished:
			// pruned at the next registration
		case op.Status == OpSucceeded:
			c.Succeeded++
		case op.Status == OpFailed:
			c.Failed++
		}
	}
	return c
}

// background is the context of an operation that outlives its request:
// bounded by Root, carrying the request's actor for the audit trail.
func (s *Service) background(req context.Context) context.Context {
	if a, ok := userctx.ActorFrom(req); ok {
		return userctx.WithActor(s.Root, a)
	}
	return s.Root
}

func (s *Service) register(op *Operation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ops == nil {
		s.ops = map[string]*Operation{}
	}
	now := s.Now()
	for id, o := range s.ops {
		if o.FinishedAt != nil && now.Sub(*o.FinishedAt) > keepFinished {
			delete(s.ops, id)
		}
	}
	s.ops[op.ID] = op
}

// update mutates an operation under the lock and publishes its progress.
func (s *Service) update(op *Operation, fn func(*Operation)) {
	s.mu.Lock()
	fn(op)
	snapshot := *op
	snapshot.Steps = slices.Clone(op.Steps)
	s.mu.Unlock()
	s.Events.Publish(port.Event{
		Type:     port.EventKeyOperation,
		ServerID: op.ServerID,
		ID:       op.ID,
		Data:     snapshot,
		At:       s.Now(),
	})
}

// addStep appends a step that was not planned (e.g. rollback).
func (s *Service) addStep(op *Operation, name string) {
	s.update(op, func(o *Operation) {
		o.Steps = append(o.Steps, Step{
			Name:   name,
			Status: StepRunning,
		})
	})
}

func (s *Service) step(op *Operation, name, status, msg string) {
	s.update(op, func(o *Operation) {
		for i := range o.Steps {
			if o.Steps[i].Name == name {
				o.Steps[i].Status, o.Steps[i].Message = status, msg
			}
		}
	})
}

func (s *Service) finish(op *Operation, ok bool, msg string) {
	now := s.Now()
	s.update(op, func(o *Operation) {
		o.Status, o.Message, o.FinishedAt = OpFailed, msg, &now
		if ok {
			o.Status = OpSucceeded
		}
		for i := range o.Steps {
			if o.Steps[i].Status == StepPending {
				o.Steps[i].Status = StepSkipped
			}
		}
	})
}

func newOperation(kind string, srv *entity.Server, credID uint, user string, steps []string, now time.Time) *Operation {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
	op := &Operation{
		ID:           hex.EncodeToString(b),
		Kind:         kind,
		ServerID:     srv.ID,
		ServerName:   srv.Name,
		CredentialID: credID,
		RemoteUser:   user,
		Status:       OpRunning,
		StartedAt:    now,
	}
	for _, n := range steps {
		op.Steps = append(op.Steps, Step{
			Name:   n,
			Status: StepPending,
		})
	}
	return op
}

// load validates the common preconditions of an operation.
func (s *Service) load(ctx context.Context, serverID, credentialID uint, user string) (*entity.Server, *entity.Credential, error) {
	v := &errs.ValidationError{}
	if !usernameRe.MatchString(user) {
		v.Add("remote_user", "must be a valid Linux user name")
	}
	srv, err := s.Servers.GetByID(ctx, serverID)
	if errors.Is(err, errs.ErrNotFound) {
		v.Add("server_id", "server not found")
	} else if err != nil {
		return nil, nil, err
	}
	cred, err := s.Credentials.GetByID(ctx, credentialID)
	switch {
	case errors.Is(err, errs.ErrNotFound):
		v.Add("credential_id", "credential not found")
	case err != nil:
		return nil, nil, err
	case !cred.IsActive():
		v.Add("credential_id", "the credential is disabled")
	}
	if err := v.OrNil(); err != nil {
		return nil, nil, err
	}
	if srv.HostKey == "" || srv.HostKeyStatus != vo.HostKeyTrusted {
		return nil, nil, ErrHostKeyNotTrusted
	}
	return srv, cred, nil
}

func target(srv *entity.Server, user string) port.SSHTarget {
	return port.SSHTarget{
		Host:           srv.Host,
		Port:           srv.Port,
		User:           user,
		TrustedHostKey: srv.HostKey,
	}
}

// failureMessage turns an SSH error into a sanitized, actionable message.
func failureMessage(err error, user, phase string) string {
	switch {
	case errors.Is(err, port.ErrRemotePermission):
		return "User " + user + " has no permission to write ~/.ssh/authorized_keys (or it is a symlink/irregular file). Nothing was changed."
	case errors.Is(err, credential.ErrDisabled):
		return "The credential is disabled."
	}
	cat := port.CategoryOf(err)
	msg := cat.Message()
	if cat == vo.ErrAuthFailed && phase == "access" {
		msg = "The temporary credential was rejected by the server."
	}
	return msg
}
