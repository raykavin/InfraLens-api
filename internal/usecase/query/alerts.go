package query

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// AlertDetail is an alert with its change history.
type AlertDetail struct {
	Alert  *entity.Alert       `json:"alert"`
	Events []entity.AlertEvent `json:"events"`
}

// SearchAlerts lists alerts.
func (s *Service) SearchAlerts(ctx context.Context, f port.AlertFilter, page pagination.Page) (pagination.Result[entity.Alert], error) {
	res, err := s.Alerts.Search(ctx, f, page)
	if err != nil {
		return res, err
	}
	return res, s.linkContainers(ctx, res.Data)
}

// linkContainers fills ContainerID on Docker alerts with the newest
// instance of their identity, so the UI can open the container.
func (s *Service) linkContainers(ctx context.Context, alerts []entity.Alert) error {
	var refs []port.IdentityRef
	for _, a := range alerts {
		if a.Kind.IsDocker() && a.Resource != "" {
			refs = append(refs, port.IdentityRef{
				ServerID: a.ServerID,
				Key:      a.Resource,
			})
		}
	}
	if len(refs) == 0 {
		return nil
	}
	ids, err := s.Containers.LatestByIdentity(ctx, refs)
	if err != nil {
		return err
	}
	for i := range alerts {
		if id, ok := ids[port.IdentityRef{
			ServerID: alerts[i].ServerID,
			Key:      alerts[i].Resource,
		}]; ok {
			alerts[i].ContainerID = &id
		}
	}
	return nil
}

// GetAlert returns one alert and its events.
func (s *Service) GetAlert(ctx context.Context, id uint) (*AlertDetail, error) {
	a, err := s.Alerts.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	ev, err := s.Alerts.Events(ctx, id)
	if err != nil {
		return nil, err
	}
	one := []entity.Alert{*a}
	if err := s.linkContainers(ctx, one); err != nil {
		return nil, err
	}
	return &AlertDetail{
		Alert:  &one[0],
		Events: ev,
	}, nil
}
