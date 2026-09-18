package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Update edits a server. Changing host or port resets the trusted host
// key: a different address is a different identity until confirmed.
func (s *Service) Update(ctx context.Context, id uint, in Input) (*entity.Server, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.validate(ctx, &in); err != nil {
		return nil, err
	}
	detail := ""
	if srv.Host != in.Host || srv.Port != in.Port {
		srv.HostKey, srv.HostKeyFingerprint, srv.HostKeyVerifiedAt = "", "", nil
		srv.PendingHostKey, srv.PendingHostKeyFingerprint = "", ""
		srv.HostKeyStatus = vo.HostKeyUnknown
		detail = "address changed; host key must be confirmed again"
	}
	wasMonitored := srv.IsMonitored()
	srv.Name, srv.Description, srv.Host, srv.Port = in.Name, in.Description, in.Host, in.Port
	srv.Username, srv.CredentialID, srv.Tags = in.Username, in.CredentialID, in.Tags
	srv.MonitoringEnabled = in.MonitoringEnabled
	srv.Credential = nil

	err = s.Servers.Update(ctx, srv)
	if err == nil {
		err = s.applyMonitoringChange(ctx, srv, wasMonitored)
	}
	s.Audit.Record(ctx, "server.update", "server", &srv.ID, label(srv), err, detail)
	if err != nil {
		return nil, err
	}
	s.changed(srv.ID)
	return s.Servers.GetByID(ctx, srv.ID) // reload with the credential for the response
}

func (s *Service) applyMonitoringChange(ctx context.Context, srv *entity.Server, wasMonitored bool) error {
	switch now := srv.IsMonitored(); {
	case wasMonitored && !now:
		return s.stopMonitoring(ctx, srv.ID)
	case !wasMonitored && now:
		return s.startMonitoring(ctx, srv.ID)
	}
	return nil
}
