package rule

import "context"

// Delete removes a rule and its associations. The deliveries it created
// stay in the history (they name the rule) until retention.
func (s *Service) Delete(ctx context.Context, id uint) error {
	r, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return err
	}
	err = s.Repo.Delete(ctx, id)
	s.Audit.Record(ctx, "notification_rule.delete", "notification_rule", &r.ID, r.Name, err, detail(*r))
	return err
}
