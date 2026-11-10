package webhook

import "context"

// Delete removes a webhook and its secret for good.
func (s *Service) Delete(ctx context.Context, id uint) error {
	w, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return err
	}
	err = s.Repo.Delete(ctx, id)
	s.Audit.Record(ctx, "webhook.delete", "webhook", &w.ID, w.Name, err, host(w.URL))
	return err
}
