package monitoring

import (
	"context"
	"errors"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

type fakeSource struct {
	mu      sync.Mutex
	servers []entity.Server
}

func (f *fakeSource) set(ids ...uint) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.servers = nil
	for _, id := range ids {
		f.servers = append(f.servers, entity.Server{BaseModel: entity.BaseModel{ID: id}})
	}
}

func (f *fakeSource) ListMonitored(context.Context) ([]entity.Server, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]entity.Server(nil), f.servers...), nil
}

type nopPublisher struct{}

func (nopPublisher) Publish(port.Event) {}

func newScheduler(src ServerSource, run func(context.Context, uint) error, max int) *Scheduler {
	return &Scheduler{
		Source: src,
		Run:    run,
		Cadence: func() Cadence {
			return Cadence{
				Interval:      100 * time.Millisecond,
				Timeout:       time.Second,
				MaxConcurrent: max,
			}
		},
		Refresh: 20 * time.Millisecond,
		Tick:    5 * time.Millisecond,
		Log:     nopLogger{},
		Events:  nopPublisher{},
		Now:     time.Now,
	}
}

func TestScheduler_LimitsConcurrencyAndNeverOverlapsAServer(t *testing.T) {
	src := &fakeSource{}
	src.set(1, 2, 3, 4, 5, 6)
	var inFlight, peak int32
	var mu sync.Mutex
	perServer := map[uint]int{}
	overlap := false
	run := func(ctx context.Context, id uint) error {
		mu.Lock()
		perServer[id]++
		if perServer[id] > 1 {
			overlap = true
		}
		mu.Unlock()
		n := atomic.AddInt32(&inFlight, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		time.Sleep(150 * time.Millisecond) // longer than the interval
		atomic.AddInt32(&inFlight, -1)
		mu.Lock()
		perServer[id]--
		mu.Unlock()
		return nil
	}
	s := newScheduler(src, run, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()
	time.Sleep(700 * time.Millisecond)
	cancel()
	<-done

	if peak > 2 {
		t.Fatalf("peak concurrency %d > 2", peak)
	}
	if overlap {
		t.Fatal("two collections of the same server overlapped")
	}
	if st := s.Stats(); st.Completed < 4 || st.Running {
		t.Fatalf("stats %+v", st)
	}
}

func TestScheduler_PicksUpChangesWithoutRestart(t *testing.T) {
	src := &fakeSource{}
	src.set(1)
	var mu sync.Mutex
	seen := map[uint]int{}
	run := func(_ context.Context, id uint) error {
		mu.Lock()
		seen[id]++
		mu.Unlock()
		return nil
	}
	s := newScheduler(src, run, 4)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()

	time.Sleep(250 * time.Millisecond)
	src.set(2) // server 1 disabled, server 2 added
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	before := seen[1]
	mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if seen[2] == 0 {
		t.Fatal("new server was never collected")
	}
	if seen[1] != before {
		t.Fatalf("disabled server kept being collected: %d -> %d", before, seen[1])
	}
}

func TestScheduler_AppliesSettingChangesWithoutRestart(t *testing.T) {
	src := &fakeSource{}
	src.set(1, 2, 3, 4, 5, 6)
	var limit, inFlight, peak atomic.Int32
	limit.Store(1)
	run := func(context.Context, uint) error {
		n := inFlight.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(50 * time.Millisecond)
		inFlight.Add(-1)
		return nil
	}
	s := newScheduler(src, run, 0)
	s.Cadence = func() Cadence { // read at every tick, like the settings snapshot
		return Cadence{
			Interval:      100 * time.Millisecond,
			Timeout:       time.Second,
			MaxConcurrent: int(limit.Load()),
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()

	time.Sleep(300 * time.Millisecond)
	if p := peak.Load(); p != 1 {
		t.Fatalf("peak %d with a limit of 1", p)
	}
	limit.Store(3)
	peak.Store(0)
	time.Sleep(400 * time.Millisecond)
	cancel()
	<-done
	if p := peak.Load(); p < 2 || p > 3 {
		t.Fatalf("peak %d after raising the limit to 3", p)
	}
	if st := s.Stats(); st.MaxConcurrent != 3 {
		t.Fatalf("stats %+v", st)
	}
}

func TestScheduler_IsolatesFailuresAndPanics(t *testing.T) {
	src := &fakeSource{}
	src.set(1, 2)
	var ok int32
	run := func(_ context.Context, id uint) error {
		if id == 1 {
			panic("simulated collector bug")
		}
		atomic.AddInt32(&ok, 1)
		return errors.New("simulated failure")
	}
	s := newScheduler(src, run, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()
	time.Sleep(400 * time.Millisecond)
	cancel()
	<-done
	if atomic.LoadInt32(&ok) < 2 {
		t.Fatal("a failing server stopped the others")
	}
	if s.Stats().Errors == 0 {
		t.Fatal("errors not counted")
	}
}

func TestScheduler_StopCancelsWithShutdownCause(t *testing.T) {
	src := &fakeSource{}
	src.set(1)
	started := make(chan struct{})
	var once sync.Once
	var cause atomic.Value
	run := func(ctx context.Context, _ uint) error {
		once.Do(func() { close(started) })
		<-ctx.Done()
		cause.Store(context.Cause(ctx))
		return ctx.Err()
	}
	s := newScheduler(src, run, 1)
	s.Cadence = func() Cadence {
		return Cadence{
			Interval:      100 * time.Millisecond,
			Timeout:       time.Minute,
			MaxConcurrent: 1,
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after cancel")
	}
	if c, _ := cause.Load().(error); !errors.Is(c, errShutdown) {
		t.Fatalf("cause %v", c)
	}
}

func TestScheduler_PhaseSpreadsServers(t *testing.T) {
	s := &Scheduler{Cadence: func() Cadence { return Cadence{Interval: time.Minute} }}
	seen := map[time.Duration]bool{}
	for id := uint(1); id <= 50; id++ {
		p := s.phase(id)
		if p < 0 || p >= time.Minute {
			t.Fatalf("phase %s out of range", p)
		}
		seen[p.Truncate(6*time.Second)] = true
	}
	if len(seen) < 8 {
		t.Fatalf("phases poorly spread over the interval: %d buckets", len(seen))
	}
}

// A shorter interval applies at once: servers waiting out the old one are
// rescheduled within the new interval.
func TestScheduler_ShorterIntervalAppliesAtOnce(t *testing.T) {
	src := &fakeSource{}
	src.set(1, 2, 3, 4)
	var interval atomic.Int64
	interval.Store(int64(time.Hour))
	var mu sync.Mutex
	ran := map[uint]int{}
	runs := func() map[uint]int {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(ran)
	}
	s := newScheduler(src, func(_ context.Context, id uint) error {
		mu.Lock()
		defer mu.Unlock()
		ran[id]++
		return nil
	}, 4)
	s.Cadence = func() Cadence {
		return Cadence{
			Interval:      time.Duration(interval.Load()),
			Timeout:       time.Second,
			MaxConcurrent: 4,
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	time.Sleep(100 * time.Millisecond)
	if got := runs(); len(got) != 0 {
		t.Fatalf("ran before its phase in the 1h interval: %v", got)
	}
	interval.Store(int64(100 * time.Millisecond))
	time.Sleep(400 * time.Millisecond)
	if got := runs(); len(got) != 4 {
		t.Fatalf("servers still waiting out the old interval: %v", got)
	}
}
