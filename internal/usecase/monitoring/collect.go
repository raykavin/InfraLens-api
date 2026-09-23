package monitoring

import (
	"context"
	"errors"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
)

// Runner collects one server: it reads the registration, performs the SSH
// collection outside any transaction and hands the outcome to the
// Recorder.
type Runner struct {
	Servers   port.ServerRepository
	Creds     *credential.Service
	Collector port.MetricsCollector
	Recorder  *Recorder
	Events    port.EventPublisher
	Log       port.Logger
	Now       func() time.Time
	// WriteTimeout bounds the database work after the collection.
	WriteTimeout time.Duration
}

// Collect runs one collection. It returns nil when the server is no longer
// monitored and does not record attempts interrupted by shutdown.
func (r *Runner) Collect(ctx context.Context, serverID uint) error {
	srv, err := r.Servers.GetByID(ctx, serverID)
	if err != nil {
		return err
	}
	if !srv.IsMonitored() {
		return nil
	}
	a := Attempt{
		ServerID:  serverID,
		StartedAt: r.Now(),
	}

	target, auth, observed, err := sshAccess(r.Creds, srv)
	if err != nil {
		return err
	}
	if a.Err = observed; observed == nil {
		a.Snapshot, a.Err = r.Collector.Collect(ctx, target, auth)
		clear(auth.PrivateKeyPEM)
	}
	a.FinishedAt = r.Now()

	if ctx.Err() != nil && errors.Is(context.Cause(ctx), errShutdown) {
		return nil // interrupted by shutdown: not an observation of the server
	}
	var hk *port.HostKeyError
	if errors.As(a.Err, &hk) && hk.Presented.Key != "" {
		r.blockHostKey(ctx, srv.ID, hk)
	}
	if a.Err != nil && !a.Snapshot.Empty() {
		r.Log.WithField("server_id", serverID).WithField("category", port.CategoryOf(a.Err)).
			Debug("partial collection")
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.WriteTimeout)
	defer cancel()
	return r.Recorder.Record(wctx, a)
}

// sshAccess resolves the target and decrypted credential of a server.
// observed is a condition to record as the attempt outcome (no credential,
// untrusted host key, disabled credential); err is an internal failure.
// The caller must clear auth.PrivateKeyPEM after use.
func sshAccess(creds *credential.Service, srv *entity.Server) (target port.SSHTarget, auth port.SSHAuth, observed, err error) {
	switch {
	case srv.Credential == nil:
		return target, auth, &port.SSHError{
			Category: vo.ErrNoCredential,
			Err:      errors.New("no credential"),
		}, nil
	case srv.HostKeyStatus == vo.HostKeyMismatch:
		// Blocked until an operator reviews the new key.
		return target, auth, &port.HostKeyError{Status: vo.HostKeyMismatch}, nil
	case srv.HostKey == "":
		return target, auth, &port.HostKeyError{Status: vo.HostKeyUnknown}, nil
	}
	auth, err = creds.Auth(srv.Credential)
	if errors.Is(err, credential.ErrDisabled) {
		return target, auth, &port.SSHError{
			Category: vo.ErrCredentialDisabled,
			Err:      err,
		}, nil
	}
	if err != nil {
		return target, auth, nil, err
	}
	return port.SSHTarget{
		Host:           srv.Host,
		Port:           srv.Port,
		User:           srv.Username,
		TrustedHostKey: srv.HostKey,
	}, auth, nil, nil
}

// blockHostKey records a key presented by a server whose identity changed
// so the operator can review it; collections stay blocked meanwhile.
func (r *Runner) blockHostKey(ctx context.Context, serverID uint, hk *port.HostKeyError) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.WriteTimeout)
	defer cancel()
	srv, err := r.Servers.GetByID(ctx, serverID)
	if err != nil {
		r.Log.WithError(err).Error("load server to record host key")
		return
	}
	srv.PendingHostKey, srv.PendingHostKeyFingerprint, srv.HostKeyStatus = hk.Presented.Key, hk.Presented.Fingerprint, hk.Status
	srv.Credential = nil
	if err := r.Servers.Update(ctx, srv); err != nil {
		r.Log.WithError(err).Error("record presented host key")
		return
	}
	r.Log.WithField("server_id", serverID).WithField("fingerprint", hk.Presented.Fingerprint).
		Warn("host key differs from the trusted one; collections blocked until reviewed")
	r.Events.Publish(port.Event{
		Type:     port.EventServerChanged,
		ServerID: serverID,
		At:       r.Now(),
	})
}

// errShutdown is the cancellation cause set by the scheduler on stop.
var errShutdown = errors.New("collector shutting down")
