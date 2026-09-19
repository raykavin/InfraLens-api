package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// SetMonitoring enables or disables collections for a server. Disabling
// stops new collections and keeps metrics, incidents and alerts.
func (s *Service) SetMonitoring(ctx context.Context, id uint, enabled bool) (*entity.Server, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	was := srv.IsMonitored()
	srv.MonitoringEnabled = enabled
	srv.Credential = nil
	err = s.Servers.Update(ctx, srv)
	if err == nil {
		err = s.applyMonitoringChange(ctx, srv, was)
	}
	op := "server.monitoring.disable"
	if enabled {
		op = "server.monitoring.enable"
	}
	s.Audit.Record(ctx, op, "server", &srv.ID, label(srv), err, "")
	if err != nil {
		return nil, err
	}
	s.changed(id)
	return srv, nil
}
