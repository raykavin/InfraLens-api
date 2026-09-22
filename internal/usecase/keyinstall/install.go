package keyinstall

import (
	"context"
	"fmt"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
)

// InstallRequest installs a managed credential's public key for a remote
// user, using a temporary access credential.
type InstallRequest struct {
	ServerID     uint
	CredentialID uint
	RemoteUser   string
	Access       Access
	// UseForMonitoring associates the credential and user with the server
	// once the new key is verified.
	UseForMonitoring bool
}

const (
	stepHostKey = "verify_host_identity"
	stepInstall = "install_public_key"
	stepVerify  = "verify_new_key"
	stepRollbk  = "rollback"
	stepUpdate  = "update_association"
)

// StartInstall validates the request and starts the operation in the
// background. The returned operation reports progress.
func (s *Service) StartInstall(ctx context.Context, req InstallRequest) (*Operation, error) {
	if req.Access.empty() {
		req.Access.clear()
		return nil, errs.Invalid("access", "a password or a private key for the initial access is required")
	}
	srv, cred, err := s.load(ctx, req.ServerID, req.CredentialID, req.RemoteUser)
	if err != nil {
		req.Access.clear()
		return nil, err
	}
	op := newOperation(KindInstall, srv, cred.ID, req.RemoteUser,
		[]string{stepHostKey, stepInstall, stepVerify, stepUpdate}, s.Now())
	s.register(op)
	bg := s.background(ctx)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer req.Access.clear()
		s.runInstall(bg, op, srv, cred, req)
	}()
	return s.Get(op.ID)
}

func (s *Service) runInstall(bg context.Context, op *Operation, srv *entity.Server, cred *entity.Credential, req InstallRequest) {
	ctx, cancel := context.WithTimeout(bg, s.Timeout)
	defer cancel()
	t := target(srv, req.RemoteUser)
	label := fmt.Sprintf("%s / %s@%s", cred.Name, req.RemoteUser, srv.Name)
	fail := func(step, msg string, cause error) {
		s.step(op, step, StepFailed, msg)
		s.finish(op, false, msg)
		s.record(ctx, srv.ID, cred.ID, req.RemoteUser, entity.KeyFailed, msg)
		s.Audit.Record(ctx, "key.install", "server", &srv.ID, label, cause, msg)
	}

	// The identity was confirmed by the operator; every connection below
	// is refused if the server presents another key.
	s.step(op, stepHostKey, StepDone, "Trusted fingerprint "+srv.HostKeyFingerprint)

	s.step(op, stepInstall, StepRunning, "")
	added, err := s.SSH.InstallKey(ctx, t, req.Access.auth(), cred.PublicKey)
	if err != nil {
		fail(stepInstall, failureMessage(err, req.RemoteUser, "access"), err)
		return
	}
	msg := "Public key added to authorized_keys"
	if !added {
		msg = "Public key was already present; nothing duplicated"
	}
	s.step(op, stepInstall, StepDone, msg)

	s.step(op, stepVerify, StepRunning, "")
	auth, err := s.Creds.Auth(cred)
	if err == nil {
		err = s.SSH.Verify(ctx, t, auth)
		clear(auth.PrivateKeyPEM)
	}
	if err != nil {
		vmsg := "New key could not log in: " + failureMessage(err, req.RemoteUser, "verify")
		s.step(op, stepVerify, StepFailed, vmsg)
		if added {
			// Undo only what this operation added; previous access is untouched.
			s.addStep(op, stepRollbk)
			if _, rerr := s.SSH.RemoveKey(ctx, t, req.Access.auth(), cred.PublicKey); rerr != nil {
				s.step(op, stepRollbk, StepFailed, "Could not remove the added key: "+failureMessage(rerr, req.RemoteUser, "access"))
			} else {
				s.step(op, stepRollbk, StepDone, "Added key removed; previous access unchanged")
			}
		}
		s.finish(op, false, vmsg)
		s.record(ctx, srv.ID, cred.ID, req.RemoteUser, entity.KeyFailed, vmsg)
		s.Audit.Record(ctx, "key.install", "server", &srv.ID, label, err, vmsg)
		return
	}
	s.step(op, stepVerify, StepDone, "Logged in with the new key")

	s.step(op, stepUpdate, StepRunning, "")
	s.record(ctx, srv.ID, cred.ID, req.RemoteUser, entity.KeyInstalled, "")
	umsg := "Installation recorded"
	if req.UseForMonitoring {
		fresh, err := s.Servers.GetByID(ctx, srv.ID)
		if err == nil {
			fresh.CredentialID, fresh.Username, fresh.Credential = &cred.ID, req.RemoteUser, nil
			err = s.Servers.Update(ctx, fresh)
		}
		if err != nil {
			s.Log.WithError(err).WithField("server_id", srv.ID).Error("associate credential after install")
			fail(stepUpdate, "Key installed and verified, but the server could not be updated; associate it manually.", err)
			return
		}
		umsg = "Server now monitored with this credential as " + req.RemoteUser
	}
	s.step(op, stepUpdate, StepDone, umsg)
	s.finish(op, true, "Public key installed and verified")
	s.Audit.Record(ctx, "key.install", "server", &srv.ID, label, nil, msg)
	s.Events.Publish(serverChanged(srv.ID, s.Now()))
}
