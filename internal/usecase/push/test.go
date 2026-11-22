package push

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

// TestResult is the outcome of a test notification. Removed means the push
// service no longer knew the token and the device was deleted.
type TestResult struct {
	port.SendResult
	Removed bool
	SentAt  time.Time
}

// testNotice is generic on purpose: it may show on a locked screen.
var testNotice = notification.PushNotice{
	Title: "infra-lens · teste",
	Body:  "Notificação de teste enviada por você. Nenhuma ação é necessária.",
	URL:   "/account",
	Tag:   "infra-lens-test",
	Test:  true,
}

// Test sends a test notification to one of the user's devices, records the
// outcome on it and removes it when the push service no longer knows it.
func (s *Service) Test(ctx context.Context, userID, id uint) (TestResult, error) {
	if !s.Enabled() {
		return TestResult{}, ErrDisabled
	}
	sub, err := s.own(ctx, userID, id)
	if err != nil {
		return TestResult{}, err
	}
	token, err := s.open(sub)
	if err != nil {
		return TestResult{}, err
	}
	payload, err := json.Marshal(testNotice)
	if err != nil {
		return TestResult{}, err
	}
	data, err := messageData(payload, nil, nil)
	if err != nil {
		return TestResult{}, err
	}
	out := TestResult{SentAt: s.Now()}
	out.SendResult = s.Sender.Send(ctx, token, port.PushMessage{
		Data:    data,
		TTL:     5 * time.Minute,
		Urgency: "normal",
		Topic:   "test",
	})
	var failed error
	detail := string(out.Outcome)
	if out.Status != 0 {
		detail += fmt.Sprintf(" (HTTP %d)", out.Status)
	}
	switch {
	case out.Gone:
		err = s.Repo.Delete(ctx, sub.ID)
		out.Removed = err == nil
		failed = errors.New("token no longer registered")
		detail += "; unregistered device removed"
	case out.Outcome == port.SendAccepted:
		err = s.Repo.RecordResult(ctx, sub.ID, out.SentAt, "")
	default:
		err = s.Repo.RecordResult(ctx, sub.ID, out.SentAt, out.Error)
		failed = errors.New(out.Error)
		detail += ": " + out.Error
	}
	s.Audit.Record(ctx, "push.test", "push_subscription", &sub.ID, sub.Label, failed, detail)
	return out, err
}
