package push

import (
	"context"
	"errors"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// deliveryTTL is how long a push service may keep a notice for a device
// that is offline; older news would mislead.
const deliveryTTL = time.Hour

// Deliver makes one attempt of a notification delivery to one browser,
// notes the outcome on the device and removes a device whose token the
// push service no longer knows. A device removed since the delivery was
// created is a permanent failure. Acceptance by the push service is not
// proof that the notice was shown or read.
func (s *Service) Deliver(ctx context.Context, d *entity.NotificationDelivery) port.SendResult {
	if !s.Enabled() {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "push not configured",
		}
	}
	if d.SubscriptionID == nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "device removed",
		}
	}
	sub, err := s.Repo.GetByID(ctx, *d.SubscriptionID)
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "device removed",
		}
	case err != nil:
		return port.SendResult{
			Outcome: port.SendFailed,
			Error:   "device not readable",
		}
	}
	token, err := s.open(sub)
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "device token not decryptable",
		}
	}
	// Identifiers only besides the generic notice: the page shows the
	// details through the API, after signing in.
	data, err := messageData(d.Payload, notification.PushActions(d.AlertID, d.ServerID), map[string]string{
		"delivery_id": d.PublicID, "event": d.EventType, "severity": string(d.Severity),
		"alert_id": idText(d.AlertID), "server_id": idText(d.ServerID),
	})
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "notice not readable",
		}
	}
	msg := port.PushMessage{
		Data:    data,
		TTL:     deliveryTTL,
		Urgency: "normal",
		Topic:   notification.SuppressedNotice.Tag,
	}
	if d.Severity == vo.SeverityCritical {
		msg.Urgency = "high"
	}
	if d.AlertID != nil {
		msg.Topic = notification.CorrelationID(*d.AlertID) // a newer notice of the alert replaces an undelivered one
	}
	res := s.Sender.Send(ctx, token, msg)
	// The device's last result is informative: the delivery records the
	// outcome either way, and a token not removed now is reported as gone
	// again on its next send.
	_ = s.note(ctx, sub.ID, res)
	return res
}

// note records a send's outcome on the device, removing it when expired.
func (s *Service) note(ctx context.Context, id uint, res port.SendResult) error {
	switch {
	case res.Gone:
		return s.Repo.Delete(ctx, id)
	case res.Outcome == port.SendAccepted:
		return s.Repo.RecordResult(ctx, id, s.Now(), "")
	default:
		return s.Repo.RecordResult(ctx, id, s.Now(), res.Error)
	}
}
