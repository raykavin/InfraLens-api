package rule

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Search lists rules by name; query matches name and description.
func (s *Service) Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.NotificationRule], error) {
	return s.Repo.Search(ctx, query, page)
}
