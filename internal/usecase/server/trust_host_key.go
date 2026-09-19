package server

import (
	"context"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// TrustHostKey registers the pending host key as trusted. The operator
// must send the fingerprint they verified, and it must be exactly the one
// the server presented in the last check; a different key requires a new
// check.
func (s *Service) TrustHostKey(ctx context.Context, id uint, fingerprint string) (*entity.Server, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if srv.PendingHostKey == "" || fingerprint == "" || fingerprint != srv.PendingHostKeyFingerprint {
		s.Audit.Record(ctx, "server.host_key.trust", "server", &srv.ID, label(srv), ErrHostKeyPending, fingerprint)
		return nil, ErrHostKeyPending
	}
	previous := srv.HostKeyFingerprint
	now := s.Now()
	srv.HostKey, srv.HostKeyFingerprint = srv.PendingHostKey, srv.PendingHostKeyFingerprint
	srv.PendingHostKey, srv.PendingHostKeyFingerprint = "", ""
	srv.HostKeyStatus, srv.HostKeyVerifiedAt = vo.HostKeyTrusted, &now
	srv.Credential = nil
	err = s.Servers.Update(ctx, srv)
	detail := "trusted " + srv.HostKeyFingerprint
	if previous != "" {
		detail += " (replaces " + previous + ")"
	}
	s.Audit.Record(ctx, "server.host_key.trust", "server", &srv.ID, label(srv), err, detail)
	if err != nil {
		return nil, err
	}
	s.changed(id)
	return srv, nil
}
