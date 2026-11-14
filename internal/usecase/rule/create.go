package rule

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Create saves a rule with its webhooks and users.
func (s *Service) Create(ctx context.Context, in Input) (*entity.NotificationRule, error) {
	r, err := s.check(ctx, in)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	r.CreatedAt, r.UpdatedAt, r.UpdatedBy = now, now, actor(ctx)
	err = s.Repo.Create(ctx, &r)
	s.Audit.Record(ctx, "notification_rule.create", "notification_rule", &r.ID, r.Name, err, detail(r))
	if err != nil {
		return nil, err
	}
	return &r, nil
}
