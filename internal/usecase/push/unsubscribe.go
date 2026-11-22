package push

import "context"

// Unsubscribe removes one of the user's devices. Another user's device is
// not found.
func (s *Service) Unsubscribe(ctx context.Context, userID, id uint) error {
	sub, err := s.own(ctx, userID, id)
	if err != nil {
		return err
	}
	err = s.Repo.Delete(ctx, id)
	s.Audit.Record(ctx, "push.unsubscribe", "push_subscription", &sub.ID, sub.Label, err, "")
	return err
}
