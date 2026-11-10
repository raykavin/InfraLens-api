package webhook

import (
	"context"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Create registers a webhook. The secret is required: every request is
// signed.
func (s *Service) Create(ctx context.Context, in Input) (View, error) {
	headers, err := s.check(in, nil, true)
	if err != nil {
		return View{}, err
	}
	secret := []byte(*in.Secret)
	encSecret, err := s.Enc.Encrypt(secret)
	clear(secret)
	if err != nil {
		return View{}, err
	}
	encHeaders, err := s.sealHeaders(headers)
	if err != nil {
		return View{}, err
	}
	now := s.Now()
	w := &entity.Webhook{
		Name:           strings.TrimSpace(in.Name),
		Description:    strings.TrimSpace(in.Description),
		URL:            strings.TrimSpace(in.URL),
		Enabled:        in.Enabled,
		Secret:         encSecret,
		Headers:        encHeaders,
		TimeoutSeconds: in.TimeoutSeconds,
		MaxAttempts:    in.MaxAttempts,
		CreatedAt:      now,
		UpdatedAt:      now,
		UpdatedBy:      actor(ctx),
	}
	err = s.Repo.Create(ctx, w)
	s.Audit.Record(ctx, "webhook.create", "webhook", &w.ID, w.Name, err, host(w.URL))
	if err != nil {
		return View{}, err
	}
	return s.view(w)
}
