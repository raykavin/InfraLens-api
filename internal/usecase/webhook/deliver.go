package webhook

import (
	"context"
	"errors"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

// Deliver makes one attempt of a notification delivery to its webhook,
// signed like every request. A webhook deleted or disabled since the
// delivery was created is a permanent failure: nothing is sent.
func (s *Service) Deliver(ctx context.Context, d *entity.NotificationDelivery) port.SendResult {
	if d.WebhookID == nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "webhook deleted",
		}
	}
	w, err := s.Repo.GetByID(ctx, *d.WebhookID)
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "webhook deleted",
		}
	case err != nil:
		return port.SendResult{
			Outcome: port.SendFailed,
			Error:   "webhook not readable",
		}
	case !w.Enabled:
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "webhook disabled",
		}
	}
	headers, err := s.headers(w)
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "webhook settings not decryptable",
		}
	}
	secret, err := s.Enc.Decrypt(w.Secret)
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "webhook settings not decryptable",
		}
	}
	defer clear(secret)
	timeout := min(time.Duration(w.TimeoutSeconds)*time.Second, s.Settings.Current().Notifications.WebhookMaxTimeout)
	return s.Sender.Send(ctx, port.WebhookRequest{
		URL:        w.URL,
		Secret:     secret,
		Headers:    headers,
		Event:      d.EventType,
		DeliveryID: d.PublicID,
		Body:       d.Payload,
		Timeout:    timeout,
	})
}
