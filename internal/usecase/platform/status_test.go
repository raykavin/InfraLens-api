package platform

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	domain "github.com/raykavin/infra-lens/internal/domain/platform"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
)

var t0 = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

// Hand-written doubles.

type fakeReader struct {
	calls     atomic.Int32
	queueErr  error
	queue     port.NotificationQueue
	counts    []port.DeliveryCount
	audit     port.AuditFailureCounts
	sessions  port.SessionCounts
	overdueAt time.Time
}

func (f *fakeReader) NotificationQueue(ctx context.Context, before time.Time) (port.NotificationQueue, error) {
	f.calls.Add(1)
	f.overdueAt = before
	if err := ctx.Err(); err != nil { // as the database driver does
		return port.NotificationQueue{}, err
	}
	return f.queue, f.queueErr
}
func (f *fakeReader) DeliveriesSince(context.Context, time.Time) ([]port.DeliveryCount, error) {
	f.calls.Add(1)
	return f.counts, nil
}
func (f *fakeReader) AuditFailuresSince(context.Context, time.Time, int) (port.AuditFailureCounts, error) {
	f.calls.Add(1)
	return f.audit, nil
}
func (f *fakeReader) Sessions(context.Context, time.Time) (port.SessionCounts, error) {
	f.calls.Add(1)
	return f.sessions, nil
}

type fakeOverview struct {
	o   port.Overview
	err error
}

func (f fakeOverview) Overview(context.Context) (port.Overview, error) { return f.o, f.err }

type fakeProbe struct{ snap port.HealthSnapshot }

func (f fakeProbe) Probe(context.Context) port.HealthSnapshot { return f.snap }

type fakeRequests struct{ stats port.RequestStats }

func (f fakeRequests) Snapshot(time.Time, int) port.RequestStats { return f.stats }

type fakeSettings struct{}

func (fakeSettings) Current() ds.Snapshot {
	return ds.Snapshot{Values: ds.Values{Retention: ds.Retention{CleanupInterval: time.Hour}}}
}

func at(d time.Duration) *time.Time {
	t := t0.Add(-d)
	return &t
}

// newService is a healthy platform: every signal fresh and fine.
func newService(r *fakeReader) *Service {
	sched := func() port.SchedulerStats {
		return port.SchedulerStats{
			Running:       true,
			LastTickAt:    at(time.Second),
			Servers:       3,
			MaxConcurrent: 10,
		}
	}
	clock := t0
	return &Service{
		Reader: r,
		Overviews: fakeOverview{o: port.Overview{
			Servers: 3,
			ByState: map[string]int{"up": 3},
		}},
		Health: fakeProbe{snap: port.HealthSnapshot{Database: port.DatabaseHealth{
			Reachable: true,
			Latency:   2 * time.Millisecond,
		}}},
		Requests:  fakeRequests{stats: port.RequestStats{Window: port.RequestMinute{Requests: 100}}},
		Settings:  fakeSettings{},
		Collector: sched,
		Docker:    sched,
		Retention: func() *port.RetentionRun { return &port.RetentionRun{RanAt: t0.Add(-10 * time.Minute)} },
		Deliveries: func() port.DeliveryActivity {
			return port.DeliveryActivity{
				Running:        true,
				Workers:        8,
				LastDispatchAt: at(time.Second),
				LastSendAt:     at(time.Second),
			}
		},
		KeyOps:      func() port.KeyOperationCounts { return port.KeyOperationCounts{Running: 1} },
		Subscribers: func() int { return 2 },
		Version:     "1.0.0",
		StartedAt:   t0.Add(-time.Hour),
		Now:         func() time.Time { return clock },
	}
}

func problem(st *Status, component string) *Problem {
	for i := range st.Problems {
		if st.Problems[i].Component == component {
			return &st.Problems[i]
		}
	}
	return nil
}

func TestStatus_HealthyPlatform(t *testing.T) {
	r := &fakeReader{counts: []port.DeliveryCount{{
		Channel: "webhook",
		Status:  "accepted",
		N:       4,
	}}}
	st := newService(r).Status(context.Background())
	if st.Platform.State != domain.Normal {
		t.Fatalf("platform %s, problems %+v", st.Platform.State, st.Problems)
	}
	if !r.overdueAt.Equal(t0.Add(-domain.DeliveryOverdue)) {
		t.Fatalf("overdue cut %v", r.overdueAt)
	}
	if st.Fleet.State != domain.Normal || st.Notifications.ByStatus["accepted"] != 4 || st.KeyOperations.Running != 1 {
		t.Fatalf("fleet %s, by status %v", st.Fleet.State, st.Notifications.ByStatus)
	}
	// Push delivered nothing in the window: its state cannot be told, which
	// is listed but does not make the platform unknown.
	if p := problem(st, "channel.push"); p == nil || p.State != domain.Unknown {
		t.Fatalf("push channel problem %+v", p)
	}
	if st.Application.EventSubscribers != 2 || len(st.Collectors) != 2 || st.Auth.State != domain.Normal || st.Auth.Sessions == nil {
		t.Fatalf("status %+v", st)
	}
}

func TestStatus_DatabaseDownMakesItsPartsUnknownWithoutAskingIt(t *testing.T) {
	r := &fakeReader{}
	s := newService(r)
	s.Health = fakeProbe{} // ping failed
	st := s.Status(context.Background())
	if st.Platform.State != domain.Unavailable || st.Database.State != domain.Unavailable {
		t.Fatalf("platform %s database %s", st.Platform.State, st.Database.State)
	}
	if n := r.calls.Load(); n != 0 {
		t.Fatalf("the database was queried %d times while down", n)
	}
	if st.Fleet.State != domain.Unknown || !slices.Contains(st.Fleet.Reasons, reasonNoDatabase) ||
		st.Notifications.ByStatus != nil || st.AuditFailures.Known {
		t.Fatalf("parts read from the database: fleet %+v notifications %+v", st.Fleet.Verdict, st.Notifications.Verdict)
	}
	if st.Problems[0].Component != "database" {
		t.Fatalf("worst problem first: %+v", st.Problems)
	}
	// The collectors keep their own state: they don't depend on the view.
	if st.Collectors[0].State != domain.Normal {
		t.Fatalf("collector %s", st.Collectors[0].State)
	}
}

func TestStatus_FailedQueryStopsTheNextReads(t *testing.T) {
	r := &fakeReader{queueErr: errors.New("timeout")}
	st := newService(r).Status(context.Background())
	if n := r.calls.Load(); n != 1 {
		t.Fatalf("reads after the failure: %d", n)
	}
	if st.Notifications.State != domain.Unknown || !slices.Contains(st.Notifications.Reasons, reasonQueryFailed) {
		t.Fatalf("notifications %+v", st.Notifications.Verdict)
	}
	if st.Platform.State != domain.Unknown {
		t.Fatalf("platform shown as %s without its notification signals", st.Platform.State)
	}
}

func TestStatus_ProblemsDrivePlatformAndFleetApart(t *testing.T) {
	r := &fakeReader{queue: port.NotificationQueue{Overdue: 2}}
	s := newService(r)
	s.Docker = func() port.SchedulerStats { return port.SchedulerStats{} } // stopped
	s.Overviews = fakeOverview{o: port.Overview{
		Servers: 2,
		ByState: map[string]int{"up": 1, "unreachable": 1},
	}}
	st := s.Status(context.Background())
	if st.Platform.State != domain.Unavailable || st.Fleet.State != domain.Critical {
		t.Fatalf("platform %s fleet %s", st.Platform.State, st.Fleet.State)
	}
	if p := problem(st, "collector.docker"); p == nil || !slices.Contains(p.Reasons, "stopped") {
		t.Fatalf("docker problem %+v", p)
	}
	if p := problem(st, "notifications"); p == nil || p.State != domain.Critical {
		t.Fatalf("notifications problem %+v", p)
	}
}

func TestStatus_CachedForEveryCallerWithinCacheFor(t *testing.T) {
	r := &fakeReader{}
	s := newService(r)
	now := t0
	s.Now = func() time.Time { return now }
	first := s.Status(context.Background())
	calls := r.calls.Load()
	now = now.Add(4 * time.Second)
	if again := s.Status(context.Background()); again != first || r.calls.Load() != calls {
		t.Fatal("recomputed within the cache window")
	}
	now = now.Add(2 * time.Second)
	if again := s.Status(context.Background()); again == first {
		t.Fatal("served past the cache window")
	}
}

func TestStatus_APendingFirstAccessNeedsAttention(t *testing.T) {
	s := newService(&fakeReader{sessions: port.SessionCounts{SetupRequired: true}})
	st := s.Status(context.Background())
	if st.Auth.State != domain.Attention || !slices.Contains(st.Auth.Reasons, "setup_required") {
		t.Fatalf("auth %+v", st.Auth)
	}
}

func TestStatus_ACallerThatLeavesDoesNotSpoilTheSharedStatus(t *testing.T) {
	s := newService(&fakeReader{})
	gone, cancel := context.WithCancel(context.Background())
	cancel() // the page that asked first was closed mid-request
	st := s.Status(gone)
	if st.Notifications.State != domain.Normal || st.Fleet.State != domain.Normal {
		t.Fatalf("the status shared with every screen depends on one caller: notifications %+v fleet %+v",
			st.Notifications.Verdict, st.Fleet.Verdict)
	}
}
