package webhook

import "context"

// GetByID returns a webhook without its secrets.
func (s *Service) GetByID(ctx context.Context, id uint) (View, error) {
	w, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return View{}, err
	}
	return s.view(w)
}
