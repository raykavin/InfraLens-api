package monitoring

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
)

// liveSettings changes like the settings service after a save in the UI.
type liveSettings struct{ p atomic.Pointer[ds.Snapshot] }

func (l *liveSettings) Current() ds.Snapshot { return *l.p.Load() }

func (l *liveSettings) cleanupEvery(d time.Duration) {
	v := testSettings.Values
	v.Retention = ds.Retention{
		Metrics:         720 * time.Hour,
		Events:          4320 * time.Hour,
		Deliveries:      720 * time.Hour,
		CleanupInterval: d,
	}
	s := ds.NewSnapshot(v, nil)
	l.p.Store(&s)
}

// A shorter cleanup interval applies without waiting out the previous one.
func TestRetention_AppliesANewIntervalWithoutRestart(t *testing.T) {
	env := newRecorderEnv(t)
	var clock atomic.Int64
	clock.Store(t0.UnixNano())
	cfg := &liveSettings{}
	cfg.cleanupEvery(24 * time.Hour)
	r := &Retention{
		Collections: postgres.CollectionRepository{DB: env.db},
		Incidents:   postgres.IncidentRepository{DB: env.db},
		Alerts:      postgres.AlertRepository{DB: env.db},
		Audit:       postgres.AuditRepository{DB: env.db},
		Containers:  postgres.ContainerRepository{DB: env.db},
		Deliveries:  postgres.DeliveryRepository{DB: env.db},
		Settings:    cfg,
		Log:         nopLogger{},
		Now:         func() time.Time { return time.Unix(0, clock.Load()).UTC() },
		Tick:        5 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Start(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	ranAfter := func(at time.Time) bool {
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if l := r.Last(); l != nil && !l.RanAt.Before(at) {
				return true
			}
		}
		return false
	}

	if !ranAfter(t0) {
		t.Fatal("no run at startup")
	}
	clock.Add(int64(2 * time.Minute))
	time.Sleep(50 * time.Millisecond) // ten ticks
	if l := r.Last(); !l.RanAt.Equal(t0) {
		t.Fatalf("ran again within the 24h interval: %v", l.RanAt)
	}
	cfg.cleanupEvery(time.Minute)
	if !ranAfter(t0.Add(2 * time.Minute)) {
		t.Fatal("the 1-minute interval was not applied")
	}
}
