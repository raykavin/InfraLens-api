package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Create registers a server. Its host key starts unknown: the first
// connection asks for an explicit confirmation of the fingerprint.
func (s *Service) Create(ctx context.Context, in Input) (*entity.Server, error) {
	if err := s.validate(ctx, &in); err != nil {
		return nil, err
	}
	srv := &entity.Server{
		Name:              in.Name,
		Description:       in.Description,
		Host:              in.Host,
		Port:              in.Port,
		Username:          in.Username,
		CredentialID:      in.CredentialID,
		Tags:              in.Tags,
		MonitoringEnabled: in.MonitoringEnabled,
		HostKeyStatus:     vo.HostKeyUnknown,
	}
	err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := s.Servers.Create(ctx, srv); err != nil {
			return err
		}
		state := vo.AvailabilityPending
		if !in.MonitoringEnabled {
			state = vo.AvailabilityDisabled
		}
		return s.Statuses.Save(ctx, &entity.ServerStatus{
			ServerID: srv.ID,
			State:    state,
		})
	})
	s.Audit.Record(ctx, "server.create", "server", &srv.ID, label(srv), err, "")
	if err != nil {
		return nil, err
	}
	s.changed(srv.ID)
	return s.Servers.GetByID(ctx, srv.ID) // reload with the credential for the response
}
