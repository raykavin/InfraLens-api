package webhook

import (
	"context"
	"strings"
)

// Update replaces the editable fields of a webhook; the secret and header
// values the input leaves out keep their stored values.
func (s *Service) Update(ctx context.Context, id uint, in Input) (View, error) {
	w, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return View{}, err
	}
	stored, err := s.headers(w)
	if err != nil {
		return View{}, err
	}
	headers, err := s.check(in, stored, false)
	if err != nil {
		return View{}, err
	}
	detail := host(strings.TrimSpace(in.URL))
	if in.Secret != nil {
		secret := []byte(*in.Secret)
		w.Secret, err = s.Enc.Encrypt(secret)
		clear(secret)
		if err != nil {
			return View{}, err
		}
		detail += "; secret replaced"
	}
	if w.Headers, err = s.sealHeaders(headers); err != nil {
		return View{}, err
	}
	w.Name, w.Description, w.URL = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description), strings.TrimSpace(in.URL)
	w.Enabled, w.TimeoutSeconds, w.MaxAttempts = in.Enabled, in.TimeoutSeconds, in.MaxAttempts
	w.UpdatedAt, w.UpdatedBy = s.Now(), actor(ctx)
	err = s.Repo.Update(ctx, w)
	s.Audit.Record(ctx, "webhook.update", "webhook", &w.ID, w.Name, err, detail)
	if err != nil {
		return View{}, err
	}
	return s.view(w)
}
