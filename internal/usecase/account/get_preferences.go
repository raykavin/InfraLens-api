package account

import "context"

// Preferences returns the user's document.
func (s *Service) Preferences(ctx context.Context, userID uint) (Preferences, error) {
	p, at, err := s.Repo.Get(ctx, userID)
	return wrap(p, at), err
}
