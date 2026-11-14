package rule

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// GetByID returns a rule with its webhooks and users.
func (s *Service) GetByID(ctx context.Context, id uint) (*entity.NotificationRule, error) {
	return s.Repo.GetByID(ctx, id)
}
