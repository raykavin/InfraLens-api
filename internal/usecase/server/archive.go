package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// SetArchived archives (or restores) a server. An archived server is not
// collected and is hidden from default lists; its history is kept.
func (s *Service) SetArchived(ctx context.Context, id uint, archived bool) (*entity.Server, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	was := srv.IsMonitored()
	if archived {
		now := s.Now()
		srv.ArchivedAt = &now
	} else {
		srv.ArchivedAt = nil
	}
	srv.Credential = nil
	err = s.Servers.Update(ctx, srv)
	if err == nil {
		err = s.applyMonitoringChange(ctx, srv, was)
	}
	op := "server.restore"
	if archived {
		op = "server.archive"
	}
	s.Audit.Record(ctx, op, "server", &srv.ID, label(srv), err, "")
	if err != nil {
		return nil, err
	}
	s.changed(id)
	return srv, nil
}
