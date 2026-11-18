package delivery

import (
	"context"
	"fmt"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

// Remind queues a reminder of every alert still open that a rule with
// repeat_seconds notified longer ago than that. The reminder goes to the
// rule's current destinations and restarts the count.
func (s *Service) Remind(ctx context.Context) error {
	rules, err := s.Rules.ListEnabled(ctx)
	if err != nil {
		return err
	}
	created := 0
	defer func() {
		if created > 0 {
			s.changed(s.Now())
		}
	}()
	for _, r := range rules {
		if r.RepeatSeconds == 0 {
			continue
		}
		due, err := s.Repo.ReminderCandidates(ctx, r.ID, s.Now().Add(-time.Duration(r.RepeatSeconds)*time.Second))
		if err != nil {
			return err
		}
		for _, c := range due {
			n := 0
			err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
				ds, err := s.reminder(ctx, r, c)
				if err != nil {
					return err
				}
				n, err = s.Repo.Insert(ctx, ds)
				return err
			})
			if err != nil {
				return err
			}
			created += n
		}
	}
	return nil
}

// reminder builds the reminder deliveries of one open alert for one rule.
// The key holds the time of the notification it follows, so running twice
// creates it once.
func (s *Service) reminder(ctx context.Context, r entity.NotificationRule, c port.ReminderCandidate) ([]entity.NotificationDelivery, error) {
	a, err := s.Alerts.GetByID(ctx, c.AlertID)
	if err != nil {
		return nil, ignoreNotFound(err)
	}
	if a.Status != entity.AlertOpen {
		return nil, nil
	}
	t, err := s.trigger(ctx, a, notification.EventAlertReminder, a.Severity, a.Severity)
	if err != nil {
		return nil, err
	}
	if !notification.Matches(r, t) {
		return nil, nil
	}
	m := message{
		typ:       notification.EventAlertReminder,
		key:       fmt.Sprintf("reminder:%d:%d", a.ID, c.Last.Unix()),
		alert:     a,
		severity:  a.Severity,
		value:     a.Value,
		threshold: a.Threshold,
		trigger:   t,
		at:        s.Now(),
	}
	return s.fanOut(ctx, m, []entity.NotificationRule{r}, nil)
}
