package query

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// SearchIncidents lists incidents.
func (s *Service) SearchIncidents(ctx context.Context, f port.IncidentFilter, page pagination.Page) (pagination.Result[entity.Incident], error) {
	return s.Incidents.Search(ctx, f, page)
}

// GetIncident returns one incident.
func (s *Service) GetIncident(ctx context.Context, id uint) (*entity.Incident, error) {
	return s.Incidents.GetByID(ctx, id)
}
