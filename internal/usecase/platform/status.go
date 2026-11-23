package platform

import (
	"context"
	"slices"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	domain "github.com/raykavin/infra-lens/internal/domain/platform"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// Reasons added by the use case when a signal could not be read.
const (
	reasonQueryFailed = "query_failed"         // the database answered with an error or too late
	reasonNoDatabase  = "database_unavailable" // not asked: the database is down
)

// Status returns the operational view. A status computed less than
// CacheFor ago is served again; concurrent callers wait for one
// computation. It never fails: a signal that cannot be read makes its
// component Unknown.
func (s *Service) Status(ctx context.Context) *Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	cache := s.CacheFor
	if cache <= 0 {
		cache = defaultCache
	}
	if s.cached != nil && now.Sub(s.cached.GeneratedAt) < cache {
		return s.cached
	}
	// Shared with every caller: the request that happens to compute it must
	// not cut its reads short by leaving (queryBudget still bounds them).
	s.cached = s.compute(context.WithoutCancel(ctx))
	return s.cached
}

func (s *Service) compute(ctx context.Context) *Status {
	now := s.Now()
	st := &Status{GeneratedAt: now}
	health := s.Health.Probe(ctx)

	st.Application = Application{
		Verdict:          domain.Verdict{State: domain.Normal},
		Version:          s.Version,
		StartedAt:        s.StartedAt,
		Runtime:          health.Runtime,
		EventSubscribers: s.Subscribers(),
	}

	req := s.Requests.Snapshot(now, RequestWindow)
	st.Requests = Requests{
		Since:   req.Since,
		Window:  req.Window,
		Minutes: req.Minutes,
		Verdict: domain.EvaluateRequests(domain.Requests{
			Total:        req.Window.Requests,
			ServerErrors: req.Window.ServerErrors,
			P95:          req.Window.P95,
		}),
	}

	db := health.Database
	st.Database = Database{
		DatabaseHealth: db,
		Verdict:        domain.EvaluateDatabase(db.Reachable, db.Latency),
	}

	for _, c := range []struct {
		id    string
		stats func() port.SchedulerStats
	}{{"ssh", s.Collector}, {"docker", s.Docker}} {
		x := c.stats()
		st.Collectors = append(st.Collectors, Collector{
			ID:             c.id,
			SchedulerStats: x,
			Verdict: domain.EvaluateScheduler(domain.Scheduler{
				Running:        x.Running,
				LastTickAt:     x.LastTickAt,
				LastRefreshErr: x.LastRefreshErr,
				Delayed:        x.Delayed,
			}, now),
		})
	}

	interval := s.Settings.Current().Retention.CleanupInterval
	st.Retention = Retention{
		LastRun:  s.Retention(),
		Interval: interval,
	}
	var last *domain.Retention
	if r := st.Retention.LastRun; r != nil {
		last = &domain.Retention{
			RanAt:  r.RanAt,
			Failed: r.Failed,
		}
	}
	st.Retention.Verdict = domain.EvaluateRetention(last, interval, now)

	st.KeyOperations = s.KeyOps()

	// The database reads share one budget, and are skipped when the ping
	// already failed (each would wait for its own timeout).
	reads := reader{ok: db.Reachable}
	qctx, cancel := context.WithTimeout(ctx, queryBudget)
	defer cancel()
	st.Notifications = s.notifications(qctx, &reads)
	st.Auth = s.auth(qctx, &reads)
	st.Fleet = s.fleet(qctx, &reads)
	st.AuditFailures = s.auditFailures(qctx, &reads)

	core := []struct {
		id string
		v  domain.Verdict
	}{
		{"application", st.Application.Verdict}, {"requests", st.Requests.Verdict}, {"database", st.Database.Verdict},
		{"collector.ssh", st.Collectors[0].Verdict}, {"collector.docker", st.Collectors[1].Verdict},
		{"notifications", st.Notifications.Verdict}, {"retention", st.Retention.Verdict}, {"auth", st.Auth.Verdict},
	}
	st.Platform = domain.Verdict{State: domain.Normal}
	for _, c := range core {
		st.Platform.State = domain.Worst(st.Platform.State, c.v.State)
		st.addProblem(c.id, c.v)
	}
	// Channels and the monitored environment are listed, not part of the
	// platform's own state.
	for _, c := range st.Notifications.Channels {
		st.addProblem("channel."+c.ID, c.Verdict)
	}
	st.addProblem("fleet", st.Fleet.Verdict)
	slices.SortStableFunc(st.Problems, func(a, b Problem) int {
		return domain.Rank(b.State) - domain.Rank(a.State)
	})
	return st
}

func (st *Status) addProblem(component string, v domain.Verdict) {
	if v.State != domain.Normal {
		st.Problems = append(st.Problems, Problem{
			Component: component,
			State:     v.State,
			Reasons:   v.Reasons,
		})
	}
}

// reader tracks whether the database may still be asked.
type reader struct{ ok bool }

// unread marks v as unknown: reason tells why the signal is missing.
func (r *reader) unread(v *domain.Verdict, err error) {
	reason := reasonNoDatabase
	if r.ok && err != nil {
		reason = reasonQueryFailed
		r.ok = false // the budget is spent or the database broke: don't wait again
	}
	v.State = domain.Worst(v.State, domain.Unknown)
	if !slices.Contains(v.Reasons, reason) {
		v.Reasons = append(v.Reasons, reason)
	}
}

func (s *Service) notifications(ctx context.Context, r *reader) Notifications {
	now := s.Now()
	n := Notifications{Workers: s.Deliveries()}
	in := domain.Notifications{
		WorkersRunning: n.Workers.Running,
		LastDispatchAt: n.Workers.LastDispatchAt,
		LastSendAt:     n.Workers.LastSendAt,
	}
	var counts []port.DeliveryCount
	var err error
	if r.ok {
		var q port.NotificationQueue
		if q, err = s.Reader.NotificationQueue(ctx, now.Add(-domain.DeliveryOverdue)); err == nil {
			n.Queue = &q
			in.OutboxOldest, in.Overdue = q.OutboxOldest, q.Overdue
			counts, err = s.Reader.DeliveriesSince(ctx, now.Add(-RecentWindow))
		}
	}
	channels := map[string]*domain.Channel{entity.ChannelWebhook: {}, entity.ChannelPush: {}}
	if r.ok && err == nil {
		n.ByStatus = map[string]int{}
		for _, c := range counts {
			n.ByStatus[c.Status] += c.N
			ch, ok := channels[c.Channel]
			if !ok {
				continue
			}
			switch c.Status {
			case entity.DeliveryAccepted:
				ch.Accepted += c.N
			case entity.DeliveryFailed, entity.DeliveryExhausted:
				ch.Failed += c.N
			case entity.DeliveryPending, entity.DeliveryProcessing:
				ch.Pending += c.N
			case entity.DeliverySuppressed:
				ch.Suppressed += c.N
			}
		}
		in.Failed, in.Exhausted = n.ByStatus[entity.DeliveryFailed], n.ByStatus[entity.DeliveryExhausted]
	}
	n.Verdict = domain.EvaluateNotifications(in, now)
	known := n.ByStatus != nil
	if !known {
		r.unread(&n.Verdict, err)
	}
	for _, id := range []string{entity.ChannelWebhook, entity.ChannelPush} {
		c := Channel{
			ID:      id,
			Counts:  *channels[id],
			Verdict: domain.EvaluateChannel(*channels[id]),
		}
		if !known {
			c.Verdict = domain.Verdict{State: domain.Unknown}
			r.unread(&c.Verdict, nil)
		}
		n.Channels = append(n.Channels, c)
	}
	return n
}

func (s *Service) auth(ctx context.Context, r *reader) Auth {
	a := Auth{SSO: s.SSO}
	in := domain.Auth{SSO: s.SSO}
	if s.SSO && s.ProviderReady != nil {
		ready := s.ProviderReady()
		a.ProviderReady, in.ProviderReady = &ready, ready
	}
	var err error
	if r.ok {
		var c port.SessionCounts
		if c, err = s.Reader.Sessions(ctx, s.Now()); err == nil {
			a.Sessions = &c
			in.RevalidationFailing = c.RevalidationFailing
		}
	}
	a.Verdict = domain.EvaluateAuth(in)
	// Without SSO the sessions only inform; with it they are a signal.
	if a.Sessions == nil && s.SSO {
		r.unread(&a.Verdict, err)
	}
	return a
}

func (s *Service) fleet(ctx context.Context, r *reader) Fleet {
	var f Fleet
	var err error
	if r.ok {
		var o port.Overview
		if o, err = s.Overviews.Overview(ctx); err == nil {
			f.Overview = &o
			b := o.ByState
			f.Verdict = domain.EvaluateFleet(domain.Fleet{
				Servers:        o.Servers,
				Unreachable:    b[string(vo.AvailabilityUnreachable)] + b[string(vo.AvailabilityAuthError)],
				Degraded:       b[string(vo.AvailabilityDegraded)],
				Paused:         b[string(vo.AvailabilityDisabled)],
				CriticalAlerts: o.Alerts.Critical,
				WarningAlerts:  o.Alerts.Warning,
			})
			return f
		}
	}
	f.Verdict = domain.Verdict{State: domain.Unknown}
	r.unread(&f.Verdict, err)
	return f
}

func (s *Service) auditFailures(ctx context.Context, r *reader) AuditFailures {
	if !r.ok {
		return AuditFailures{}
	}
	c, err := s.Reader.AuditFailuresSince(ctx, s.Now().Add(-RecentWindow), auditLimit)
	if err != nil {
		var v domain.Verdict
		r.unread(&v, err) // stops the next reads; the section shows as unknown
		return AuditFailures{}
	}
	return AuditFailures{
		Total:      c.Total,
		Operations: c.Operations,
		Known:      true,
	}
}
