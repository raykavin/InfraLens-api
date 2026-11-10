package webhook

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

// TestResult is the outcome of a test send.
type TestResult struct {
	port.SendResult
	DeliveryID string
	SentAt     time.Time
}

// Test sends one signed test event (type "test", test: true) to the
// webhook, enabled or not, with a single attempt, and audits the outcome.
func (s *Service) Test(ctx context.Context, id uint) (TestResult, error) {
	w, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return TestResult{}, err
	}
	headers, err := s.headers(w)
	if err != nil {
		return TestResult{}, err
	}
	secret, err := s.Enc.Decrypt(w.Secret)
	if err != nil {
		return TestResult{}, fmt.Errorf("decrypt webhook secret: %w", err)
	}
	defer clear(secret)

	now := s.Now()
	body, err := json.Marshal(notification.Envelope{
		Version:    notification.PayloadVersion,
		ID:         rand.Text(),
		Type:       notification.EventTest,
		Test:       true,
		OccurredAt: now,
		Data:       map[string]string{"message": "Test notification from infra-lens. No action is needed."},
	})
	if err != nil {
		return TestResult{}, err
	}
	timeout := min(time.Duration(w.TimeoutSeconds)*time.Second, s.Settings.Current().Notifications.WebhookMaxTimeout)
	out := TestResult{
		DeliveryID: rand.Text(),
		SentAt:     now,
	}
	out.SendResult = s.Sender.Send(ctx, port.WebhookRequest{
		URL:        w.URL,
		Secret:     secret,
		Headers:    headers,
		Event:      notification.EventTest,
		DeliveryID: out.DeliveryID,
		Body:       body,
		Timeout:    timeout,
	})

	var failed error
	detail := string(out.Outcome)
	if out.Status != 0 {
		detail += fmt.Sprintf(" (HTTP %d)", out.Status)
	}
	if out.Outcome != port.SendAccepted {
		failed = errors.New(out.Error)
		detail += ": " + out.Error
	}
	s.Audit.Record(ctx, "webhook.test", "webhook", &w.ID, w.Name, failed, detail)
	return out, nil
}
