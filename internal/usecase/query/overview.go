package query

import (
	"context"

	"github.com/raykavin/infra-lens/internal/port"
)

// Overview returns the fleet summary.
func (s *Service) Overview(ctx context.Context) (port.Overview, error) {
	return s.Overviews.Overview(ctx)
}
