package server

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// SetDocker enables or disables container monitoring for a server. It only
// changes what infra-lens observes: nothing is changed on the server.
// Disabling closes the open Docker alerts and keeps the history.
func (s *Service) SetDocker(ctx context.Context, id uint, enabled bool) (*entity.Server, error) {
	srv, err := s.Servers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	srv.DockerEnabled = enabled
	srv.Credential = nil
	err = s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := s.Servers.Update(ctx, srv); err != nil {
			return err
		}
		st, err := s.Docker.Get(ctx, id)
		if err != nil {
			return err
		}
		if !enabled {
			st.State = entity.DockerDisabled
			if err := s.resolveAlerts(ctx, id, func(a entity.Alert) bool { return a.Kind.IsDocker() }); err != nil {
				return err
			}
		} else if st.State == entity.DockerDisabled {
			st.State = entity.DockerPending
		}
		return s.Docker.Save(ctx, st)
	})
	op := "server.docker.disable"
	if enabled {
		op = "server.docker.enable"
	}
	s.Audit.Record(ctx, op, "server", &srv.ID, label(srv), err, "")
	if err != nil {
		return nil, err
	}
	if !enabled {
		s.Evaluator.Forget(id)
		s.Events.Publish(port.Event{
			Type:     port.EventAlertChanged,
			ServerID: id,
			At:       s.Now(),
		})
	}
	s.changed(id)
	s.Events.Publish(port.Event{
		Type:     port.EventDockerChanged,
		ServerID: id,
		At:       s.Now(),
	})
	return srv, nil
}

// ContainerPolicyInput is the preferences of a container's identity.
type ContainerPolicyInput struct {
	ExpectRunning, IgnoreAlerts bool
	// UnhealthyAlerts: nil follows the global setting.
	UnhealthyAlerts *bool
}

// SetContainerPolicy stores the preferences of a container's identity
// (Compose service or name), so they survive recreations. They take
// effect on the next Docker collection.
func (s *Service) SetContainerPolicy(ctx context.Context, containerID uint, in ContainerPolicyInput) (*entity.ContainerPolicy, error) {
	c, err := s.Containers.GetByID(ctx, containerID)
	if err != nil {
		return nil, err
	}
	p := &entity.ContainerPolicy{
		ServerID:        c.ServerID,
		IdentityKey:     c.IdentityKey,
		ExpectRunning:   in.ExpectRunning,
		IgnoreAlerts:    in.IgnoreAlerts,
		UnhealthyAlerts: in.UnhealthyAlerts,
		UpdatedAt:       s.Now(),
	}
	err = s.Containers.SavePolicy(ctx, p)
	s.Audit.Record(ctx, "container.policy.update", "container", &c.ID, c.IdentityKey, err, "")
	if err != nil {
		return nil, err
	}
	s.Events.Publish(port.Event{
		Type:     port.EventDockerChanged,
		ServerID: c.ServerID,
		At:       s.Now(),
	})
	return p, nil
}
