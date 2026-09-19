package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// HostKeyCheck compares the key a server presents with the trusted one.
type HostKeyCheck struct {
	Status             vo.HostKeyStatus
	Presented          port.HostKeyInfo
	TrustedFingerprint string
}

// ScanHostKey reads the host key the server presents (no authentication)
// and records it as pending when it is not the trusted one, so the
// operator can confirm it after checking it through a trusted channel.
func (s *Service) ScanHostKey(ctx context.Context, id uint) (*HostKeyCheck, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	info, err := s.Scanner.ScanHostKey(ctx, srv.Host, srv.Port)
	if err != nil {
		s.Audit.Record(ctx, "server.host_key.scan", "server", &srv.ID, label(srv), err, string(port.CategoryOf(err)))
		return nil, err
	}
	check := &HostKeyCheck{
		Presented:          info,
		TrustedFingerprint: srv.HostKeyFingerprint,
	}
	switch {
	case srv.HostKey != "" && srv.HostKeyFingerprint == info.Fingerprint:
		check.Status = vo.HostKeyTrusted
	case srv.HostKey == "":
		check.Status = vo.HostKeyUnknown
	default:
		check.Status = vo.HostKeyMismatch
	}
	if check.Status != vo.HostKeyTrusted {
		if err := s.setPending(ctx, srv, info, check.Status); err != nil {
			return nil, err
		}
	}
	s.Audit.Record(ctx, "server.host_key.scan", "server", &srv.ID, label(srv), nil, string(check.Status)+" "+info.Fingerprint)
	return check, nil
}

// RecordPresentedKey stores a key presented during a refused connection
// (unknown or mismatch) as pending.
func (s *Service) setPending(ctx context.Context, srv *entity.Server, info port.HostKeyInfo, status vo.HostKeyStatus) error {
	srv.PendingHostKey, srv.PendingHostKeyFingerprint = info.Key, info.Fingerprint
	srv.HostKeyStatus = status
	srv.Credential = nil
	if err := s.Servers.Update(ctx, srv); err != nil {
		return err
	}
	s.changed(srv.ID)
	return nil
}
