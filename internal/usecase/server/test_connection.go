package server

import (
	"context"
	"errors"
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// ConnectionResult is the sanitized outcome of a connection test.
type ConnectionResult struct {
	OK            bool
	Category      vo.ErrorCategory
	Message       string
	HostKeyStatus vo.HostKeyStatus
	// PresentedFingerprint is set when the host key needs a confirmation.
	PresentedFingerprint string
	DurationMS           int64
}

// TestConnection connects with the server's credential and runs a no-op
// command. Unknown or changed host keys are recorded as pending and
// reported instead of being accepted.
func (s *Service) TestConnection(ctx context.Context, id uint) (*ConnectionResult, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	res := &ConnectionResult{HostKeyStatus: srv.HostKeyStatus}
	start := s.Now()
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	var opErr error
	switch {
	case srv.Credential == nil:
		res.Category = vo.ErrNoCredential
	case !srv.Credential.IsActive():
		res.Category = vo.ErrCredentialDisabled
	default:
		auth, err := s.Creds.Auth(srv.Credential)
		if err != nil {
			return nil, err
		}
		target := port.SSHTarget{
			Host:           srv.Host,
			Port:           srv.Port,
			User:           srv.Username,
			TrustedHostKey: srv.HostKey,
		}
		opErr = s.SSH.Verify(ctx, target, auth)
		clear(auth.PrivateKeyPEM)
		res.Category = port.CategoryOf(opErr)
		var hk *port.HostKeyError
		if errors.As(opErr, &hk) {
			res.HostKeyStatus, res.PresentedFingerprint = hk.Status, hk.Presented.Fingerprint
			if err := s.setPending(ctx, srv, hk.Presented, hk.Status); err != nil {
				return nil, err
			}
		}
	}
	res.OK = res.Category == vo.ErrNone
	res.Message = res.Category.Message()
	if res.OK {
		res.Message = "Connection and authentication succeeded"
	}
	if opErr == nil && !res.OK {
		opErr = errors.New(string(res.Category))
	}
	s.Audit.Record(ctx, "server.test_connection", "server", &srv.ID, label(srv), opErr, string(res.Category))
	return res, nil
}
