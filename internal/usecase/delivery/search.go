package delivery

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// Search lists deliveries, newest first, without their payloads.
func (s *Service) Search(ctx context.Context, f port.DeliveryFilter, page pagination.Page) (pagination.Result[entity.NotificationDelivery], error) {
	return s.Repo.Search(ctx, f, page)
}
