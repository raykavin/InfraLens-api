package delivery

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

// SendDue sends the deliveries that are due, a few at a time, until none
// is left: pending ones whose time came, and ones a stopped process left
// mid-attempt (their lease expired).
func (s *Service) SendDue(ctx context.Context) error {
	workers := s.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	for ctx.Err() == nil {
		now := s.Now()
		lease := now.Add(s.Settings.Current().Notifications.WebhookMaxTimeout + leaseMargin)
		ds, err := s.Repo.ClaimDue(ctx, now, lease, workers)
		if err != nil || len(ds) == 0 {
			return err
		}
		failures := make([]error, len(ds))
		var wg sync.WaitGroup
		for i := range ds {
			wg.Go(func() { failures[i] = s.send(ctx, &ds[i]) })
		}
		wg.Wait()
		s.Events.Publish(port.Event{
			Type: port.EventNotificationChanged,
			At:   s.Now(),
		})
		if err := errors.Join(failures...); err != nil {
			return err
		}
	}
	return nil
}

// send makes one attempt of d and records it with the state it leads to.
func (s *Service) send(ctx context.Context, d *entity.NotificationDelivery) error {
	started := s.Now()
	var res port.SendResult
	ch, ok := s.Channels[d.Channel]
	switch {
	case d.Attempts > d.MaxAttempts:
		// The process died during the last attempt: its outcome is unknown.
		// It is recorded as that attempt, not as one more.
		d.Attempts = d.MaxAttempts
		res = port.SendResult{
			Outcome: port.SendFailed,
			Error:   "attempt interrupted",
		}
	case !ok:
		res = port.SendResult{
			Outcome: port.SendRejected,
			Error:   "unknown channel",
		}
	default:
		res = ch.Deliver(ctx, d)
	}
	// Written even during shutdown.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	if res.Outcome == port.SendFailed && ctx.Err() != nil {
		// A stop cut the attempt short, not the destination: the delivery
		// goes back to the queue, attempt not counted, and out after the
		// restart (the destination may already have it: at least once).
		return s.Repo.Release(fctx, d.ID, s.Now())
	}
	a := &entity.NotificationAttempt{
		DeliveryID: d.ID,
		Number:     d.Attempts,
		StartedAt:  started,
		DurationMS: int(res.Duration.Milliseconds()),
		Outcome:    string(res.Outcome),
		Status:     res.Status,
		Error:      res.Error,
		Response:   res.Response,
	}
	settle(d, res, s.Now())
	return s.Repo.Finish(fctx, d, a)
}

// settle sets d's state after an attempt: accepted; pending again after a
// backoff (transient failure, attempts left); exhausted (transient
// failures until the last attempt); or failed (permanent: rejected or
// blocked, retrying cannot help).
func settle(d *entity.NotificationDelivery, res port.SendResult, now time.Time) {
	d.LeaseUntil, d.UpdatedAt, d.LastStatus, d.LastError = nil, now, res.Status, res.Error
	switch {
	case res.Outcome == port.SendAccepted:
		d.Status = entity.DeliveryAccepted
	case res.Outcome == port.SendFailed && d.Attempts < d.MaxAttempts:
		d.Status, d.NextAttemptAt = entity.DeliveryPending, now.Add(notification.Backoff(d.Attempts, res.RetryAfter))
		return
	case res.Outcome == port.SendFailed:
		d.Status = entity.DeliveryExhausted
	default:
		d.Status = entity.DeliveryFailed
	}
	d.CompletedAt = &now
}
