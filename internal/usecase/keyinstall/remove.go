package keyinstall

import (
	"context"
	"fmt"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

// RemoveRequest revokes a managed public key from a remote user. Access
// defaults to the server's current credential, which must be a different
// key than the one removed.
type RemoveRequest struct {
	ServerID     uint
	CredentialID uint
	RemoteUser   string
	Access       Access
}

const stepRemove = "remove_public_key"

// StartRemove starts the removal of a key from authorized_keys. This is
// the remote counterpart of disabling a credential in the platform.
func (s *Service) StartRemove(ctx context.Context, req RemoveRequest) (*Operation, error) {
	srv, cred, err := s.load(ctx, req.ServerID, req.CredentialID, req.RemoteUser)
	if err != nil {
		req.Access.clear()
		return nil, err
	}
	if req.Access.empty() {
		if srv.CredentialID != nil && *srv.CredentialID == cred.ID {
			return nil, ErrRemovesOwnAccess
		}
		if srv.Credential == nil || !srv.Credential.IsActive() || srv.Username != req.RemoteUser {
			return nil, errs.Invalid("access", "the platform cannot log in as this user with another key; provide a temporary access credential")
		}
		auth, err := s.Creds.Auth(srv.Credential)
		if err != nil {
			return nil, err
		}
		req.Access = Access{PrivateKey: auth.PrivateKeyPEM}
	}
	op := newOperation(KindRemove, srv, cred.ID, req.RemoteUser, []string{stepHostKey, stepRemove, stepUpdate}, s.Now())
	s.register(op)
	bg := s.background(ctx)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer req.Access.clear()
		s.runRemove(bg, op, srv, cred, req)
	}()
	return s.Get(op.ID)
}

func (s *Service) runRemove(bg context.Context, op *Operation, srv *entity.Server, cred *entity.Credential, req RemoveRequest) {
	ctx, cancel := context.WithTimeout(bg, s.Timeout)
	defer cancel()
	label := fmt.Sprintf("%s / %s@%s", cred.Name, req.RemoteUser, srv.Name)
	s.step(op, stepHostKey, StepDone, "Trusted fingerprint "+srv.HostKeyFingerprint)
	s.step(op, stepRemove, StepRunning, "")
	removed, err := s.SSH.RemoveKey(ctx, target(srv, req.RemoteUser), req.Access.auth(), cred.PublicKey)
	if err != nil {
		msg := failureMessage(err, req.RemoteUser, "access")
		s.step(op, stepRemove, StepFailed, msg)
		s.finish(op, false, msg)
		s.Audit.Record(ctx, "key.remove", "server", &srv.ID, label, err, msg)
		return
	}
	msg := "Public key removed from authorized_keys"
	if !removed {
		msg = "Public key was not present"
	}
	s.step(op, stepRemove, StepDone, msg)
	s.step(op, stepUpdate, StepRunning, "")
	s.record(ctx, srv.ID, cred.ID, req.RemoteUser, entity.KeyRemoved, "")
	s.step(op, stepUpdate, StepDone, "")
	s.finish(op, true, msg)
	s.Audit.Record(ctx, "key.remove", "server", &srv.ID, label, nil, msg)
	s.Events.Publish(serverChanged(srv.ID, s.Now()))
}

// record upserts the installation state; failures are logged only, since
// the remote operation already happened.
func (s *Service) record(ctx context.Context, serverID, credID uint, user, status, lastErr string) {
	now := s.Now()
	k := &entity.KeyInstallation{
		ServerID:     serverID,
		CredentialID: credID,
		RemoteUser:   user,
		Status:       status,
		LastError:    lastErr,
	}
	switch status {
	case entity.KeyInstalled:
		k.InstalledAt, k.VerifiedAt = &now, &now
	case entity.KeyRemoved:
		k.RemovedAt = &now
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.Installs.Upsert(wctx, k); err != nil {
		s.Log.WithError(err).WithField("server_id", serverID).Error("record key installation")
	}
	s.Events.Publish(port.Event{
		Type:     port.EventCredentialChanged,
		ServerID: serverID,
		At:       now,
	})
}

func serverChanged(id uint, at time.Time) port.Event {
	return port.Event{
		Type:     port.EventServerChanged,
		ServerID: id,
		At:       at,
	}
}
