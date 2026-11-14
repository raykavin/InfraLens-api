package rule

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Update replaces a rule and its associations. Deliveries already created
// keep going; the next events follow the new rule.
func (s *Service) Update(ctx context.Context, id uint, in Input) (*entity.NotificationRule, error) {
	old, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	r, err := s.check(ctx, in)
	if err != nil {
		return nil, err
	}
	r.ID, r.CreatedAt = old.ID, old.CreatedAt
	r.UpdatedAt, r.UpdatedBy = s.Now(), actor(ctx)
	err = s.Repo.Update(ctx, &r)
	s.Audit.Record(ctx, "notification_rule.update", "notification_rule", &r.ID, r.Name, err, detail(r))
	if err != nil {
		return nil, err
	}
	return &r, nil
}
