package delivery

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// Channel makes one attempt of a delivery over its channel.
type Channel interface {
	Deliver(ctx context.Context, d *entity.NotificationDelivery) port.SendResult
}

// Timing and sizes of the delivery loops.
const (
	defaultTick = 2 * time.Second
	remindEvery = time.Minute
	// defaultWorkers is how many deliveries are sent at once.
	defaultWorkers = 8
	// leaseMargin is added to the longest send: a delivery claimed by a
	// process that died returns to the queue after its lease.
	leaseMargin = 2 * time.Minute
	// finishTimeout bounds recording an attempt, even during shutdown.
	finishTimeout = 10 * time.Second
)

// Service holds the dispatcher, the sender and the delivery history.
type Service struct {
	Repo        port.DeliveryRepository
	Rules       port.NotificationRuleRepository
	Alerts      port.AlertRepository
	Containers  port.ContainerRepository
	Webhooks    port.WebhookRepository
	Users       port.UserRepository
	Push        port.PushRepository
	Preferences port.PreferenceRepository
	// Mapping tells which users may receive which alerts, from the SSO
	// roles of their last sign-in.
	Mapping  access.Mapping
	Channels map[string]Channel // by entity.Channel*
	Settings port.Settings
	Tx       port.TransactionRunner
	Events   port.EventPublisher
	Log      port.Logger
	Now      func() time.Time
	Tick     time.Duration // defaults to 2 s
	Workers  int           // defaults to 8

	wake chan struct{}
	once sync.Once

	// Liveness of the loops for the operations view (Unix nanoseconds).
	running      atomic.Bool
	lastDispatch atomic.Int64
	lastSend     atomic.Int64
}

// Activity reports whether the loops run and when each last ran. It never
// touches the database.
func (s *Service) Activity() port.DeliveryActivity {
	workers := s.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	return port.DeliveryActivity{
		Running:        s.running.Load(),
		Workers:        workers,
		LastDispatchAt: unixTime(s.lastDispatch.Load()),
		LastSendAt:     unixTime(s.lastSend.Load()),
	}
}

func unixTime(ns int64) *time.Time {
	if ns == 0 {
		return nil
	}
	t := time.Unix(0, ns).UTC()
	return &t
}

func (s *Service) init() {
	s.once.Do(func() { s.wake = make(chan struct{}, 1) })
}

// Start runs the dispatcher and the sender until ctx is done. Both resume
// after a restart from what is stored: outbox rows not yet dispatched, and
// deliveries pending or abandoned mid-attempt.
func (s *Service) Start(ctx context.Context) {
	s.init()
	tick := s.Tick
	if tick <= 0 {
		tick = defaultTick
	}
	s.running.Store(true)
	defer s.running.Store(false)
	var wg sync.WaitGroup
	wg.Go(func() {
		var reminded time.Time
		every(ctx, tick, nil, func() {
			s.lastDispatch.Store(s.Now().UnixNano())
			if _, err := s.Dispatch(ctx); err != nil && ctx.Err() == nil {
				s.Log.WithError(err).Error("notification dispatch failed; retrying")
			}
			if now := s.Now(); now.Sub(reminded) >= remindEvery {
				reminded = now
				if err := s.Remind(ctx); err != nil && ctx.Err() == nil {
					s.Log.WithError(err).Error("notification reminders failed; retrying")
				}
			}
		})
	})
	wg.Go(func() {
		every(ctx, tick, s.wake, func() {
			s.lastSend.Store(s.Now().UnixNano())
			if err := s.SendDue(ctx); err != nil && ctx.Err() == nil {
				s.Log.WithError(err).Error("notification sending failed; retrying")
			}
		})
	})
	wg.Wait()
}

// every runs fn now and then at each tick or wake-up, until ctx is done.
func every(ctx context.Context, tick time.Duration, wake <-chan struct{}, fn func()) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
		}
	}
}

// changed tells browsers the history changed and wakes the sender.
func (s *Service) changed(at time.Time) {
	s.init()
	s.Events.Publish(port.Event{
		Type: port.EventNotificationChanged,
		At:   at,
	})
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func webhookTarget(id uint) string { return fmt.Sprintf("webhook:%d", id) }

func pushTarget(id uint) string { return fmt.Sprintf("push:%d", id) }
