package monitoring

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// ServerSource lists the servers to collect from.
type ServerSource interface {
	ListMonitored(ctx context.Context) ([]entity.Server, error)
}

// DockerServers is the source of the Docker scheduler: the servers with
// Docker monitoring enabled.
type DockerServers struct{ Servers port.ServerRepository }

// ListMonitored implements ServerSource.
func (d DockerServers) ListMonitored(ctx context.Context) ([]entity.Server, error) {
	return d.Servers.ListDockerMonitored(ctx)
}

// Scheduler runs collections forever, independently of browsers:
//   - it re-reads the monitored servers every Refresh, so new, edited,
//     disabled and archived servers are picked up without a restart;
//   - each server runs every Interval, offset by a per-server phase so the
//     fleet is spread over the interval instead of hitting all at once;
//   - at most Cadence().MaxConcurrent collections run at the same time, and never
//     two for the same server;
//   - each collection has its own timeout and failure isolation (errors
//     and panics are logged, never stop the loop);
//   - stopping cancels running collections and waits for them.
//
// It assumes a single collector instance (see the documentation).
type Scheduler struct {
	Source ServerSource
	Run    func(ctx context.Context, serverID uint) error
	// Cadence is read at every tick, so settings changed in the UI apply
	// without a restart (from each server's next collection).
	Cadence func() Cadence
	Refresh time.Duration
	Log     port.Logger
	Events  port.EventPublisher
	Now     func() time.Time
	// Tick is the dispatch resolution; defaults to 1s.
	Tick time.Duration
	// Heartbeat is the event type of the periodic stats event; defaults
	// to port.EventCollector (the Docker scheduler uses its own).
	Heartbeat string

	mu      sync.Mutex
	entries map[uint]*entry
	running int
	stats   Stats
	wg      sync.WaitGroup
}

// Cadence is how often each server runs, how long one run may take and
// how many run at once.
type Cadence struct {
	Interval      time.Duration
	Timeout       time.Duration
	MaxConcurrent int
}

type entry struct {
	next    time.Time
	running bool
}

// Stats describes the collector for health checks and the UI.
type Stats struct {
	Running         bool       `json:"running"`
	StartedAt       *time.Time `json:"started_at"`
	LastTickAt      *time.Time `json:"last_tick_at"`
	LastRefreshAt   *time.Time `json:"last_refresh_at"`
	LastRefreshErr  string     `json:"last_refresh_error,omitempty"`
	Servers         int        `json:"servers"`
	InFlight        int        `json:"in_flight"`
	Delayed         int        `json:"delayed"`
	Completed       uint64     `json:"completed"`
	Errors          uint64     `json:"errors"`
	MaxConcurrent   int        `json:"max_concurrent"`
	IntervalSeconds float64    `json:"interval_seconds"`
}

// Start runs the loop until ctx is done, then waits for in-flight
// collections. Call it in its own goroutine.
func (s *Scheduler) Start(parent context.Context) {
	tick := s.Tick
	if tick <= 0 {
		tick = time.Second
	}
	// Collections see errShutdown as the cancellation cause, so an
	// interrupted attempt is not recorded as a server failure.
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(parent))
	defer cancel(nil)
	stop := context.AfterFunc(parent, func() { cancel(errShutdown) })
	defer stop()

	s.mu.Lock()
	now := s.Now()
	s.entries = map[uint]*entry{}
	s.stats = Stats{
		Running:   true,
		StartedAt: &now,
	}
	s.mu.Unlock()

	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	var lastRefresh, lastBeat time.Time
	for {
		now := s.Now()
		if now.Sub(lastRefresh) >= s.Refresh {
			s.refresh(ctx, now)
			lastRefresh = now
		}
		s.dispatch(ctx, now)
		if now.Sub(lastBeat) >= 15*time.Second {
			hb := s.Heartbeat
			if hb == "" {
				hb = port.EventCollector
			}
			s.Events.Publish(port.Event{
				Type: hb,
				Data: s.Stats(),
				At:   now,
			})
			lastBeat = now
		}
		select {
		case <-ctx.Done():
			s.wg.Wait()
			s.mu.Lock()
			s.stats.Running = false
			s.mu.Unlock()
			return
		case <-ticker.C:
		}
	}
}

// Stats returns a snapshot of the collector state.
func (s *Scheduler) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Servers, st.InFlight = len(s.entries), s.running
	return st
}

func (s *Scheduler) refresh(ctx context.Context, now time.Time) {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	servers, err := s.Source.ListMonitored(rctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.LastRefreshAt = &now
	if err != nil {
		// Keep the previous schedule; the database may be briefly away.
		s.stats.LastRefreshErr = "could not load servers"
		s.Log.WithError(err).Error("scheduler: list monitored servers")
		return
	}
	s.stats.LastRefreshErr = ""
	seen := make(map[uint]bool, len(servers))
	for _, srv := range servers {
		seen[srv.ID] = true
		if _, ok := s.entries[srv.ID]; !ok {
			s.entries[srv.ID] = &entry{next: now.Add(s.phase(srv.ID))}
		}
	}
	for id, e := range s.entries {
		if !seen[id] && !e.running {
			delete(s.entries, id)
		}
	}
	// Running entries of removed servers are dropped when they finish.
	for id, e := range s.entries {
		if !seen[id] {
			e.next = time.Time{}
		}
	}
}

// phase spreads servers over the interval deterministically.
func (s *Scheduler) phase(id uint) time.Duration {
	const golden = 0.6180339887
	f := float64(id) * golden
	f -= float64(int64(f))
	return time.Duration(f * float64(s.Cadence().Interval))
}

func (s *Scheduler) dispatch(ctx context.Context, now time.Time) {
	c := s.Cadence()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.LastTickAt = &now
	s.stats.MaxConcurrent, s.stats.IntervalSeconds = c.MaxConcurrent, c.Interval.Seconds()
	delayed := 0
	for id, e := range s.entries {
		if !e.running && e.next.Sub(now) > c.Interval {
			e.next = now.Add(s.phase(id)) // the interval was shortened: don't wait out the old one
		}
		if e.running || e.next.IsZero() || now.Before(e.next) {
			continue
		}
		if s.running >= c.MaxConcurrent {
			delayed++ // global limit reached; retried on the next tick
			continue
		}
		e.running = true
		// Fixed cadence; if we fell behind, restart from now.
		if e.next = e.next.Add(c.Interval); e.next.Before(now) {
			e.next = now.Add(c.Interval)
		}
		s.running++
		s.wg.Add(1)
		go s.work(ctx, id, c.Timeout)
	}
	s.stats.Delayed = delayed
}

func (s *Scheduler) work(ctx context.Context, id uint, timeout time.Duration) {
	var err error
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
		s.mu.Lock()
		s.running--
		s.stats.Completed++
		if err != nil {
			s.stats.Errors++
		}
		if e, ok := s.entries[id]; ok {
			e.running = false
			if e.next.IsZero() {
				delete(s.entries, id)
			}
		}
		s.mu.Unlock()
		if err != nil {
			s.Log.WithError(err).WithField("server_id", id).Error("collection failed")
		}
		s.wg.Done()
	}()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err = s.Run(cctx, id)
}
