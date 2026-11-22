package platform

import (
	"slices"
	"time"
)

// State is the operational state of a component.
type State string

// States, from the best to the worst: Worst orders them this way.
const (
	Normal      State = "normal"
	Maintenance State = "maintenance" // stopped on purpose (e.g. monitoring paused)
	Unknown     State = "unknown"     // no signal to decide: never shown as normal
	Attention   State = "attention"
	Critical    State = "critical"
	Unavailable State = "unavailable"
)

var rank = map[State]int{
	Normal:      0,
	Maintenance: 1,
	Unknown:     2,
	Attention:   3,
	Critical:    4,
	Unavailable: 5,
}

// Rank orders the states by severity: Normal is 0, Unavailable the highest.
func Rank(s State) int { return rank[s] }

// Worst returns the most severe of the states (Normal for none).
func Worst(states ...State) State {
	w := Normal
	for _, s := range states {
		if rank[s] > rank[w] {
			w = s
		}
	}
	return w
}

// Verdict is a state and the reasons for it, as stable codes the UI names.
type Verdict struct {
	State   State
	Reasons []string
}

// raise moves the verdict to s when s is worse, and records the reason.
func (v *Verdict) raise(s State, reason string) {
	v.State = Worst(v.State, s)
	if reason != "" && !slices.Contains(v.Reasons, reason) {
		v.Reasons = append(v.Reasons, reason)
	}
}

// Thresholds of the rules. Each is the point where an operator should look.
const (
	// SchedulerStall: a scheduler loop ticks every second; this long without
	// a tick means it stopped working (the same rule as /healthz).
	SchedulerStall = 30 * time.Second
	// DatabaseSlow and DatabaseCritical bound the round trip of a ping.
	DatabaseSlow     = 250 * time.Millisecond
	DatabaseCritical = time.Second
	// OutboxLate and OutboxStuck bound the age of the oldest alert event
	// waiting to be turned into deliveries (the dispatcher runs every 2s).
	OutboxLate  = time.Minute
	OutboxStuck = 5 * time.Minute
	// DeliveryOverdue: a delivery due this long ago and still waiting means
	// the senders are not draining the queue.
	DeliveryOverdue = 5 * time.Minute
	// WorkerStall: the notification loops tick every 2s.
	WorkerStall = time.Minute
	// RetentionGrace is added to twice the cleanup interval before a missed
	// run is reported.
	RetentionGrace = 5 * time.Minute
	// RequestsMinimum is the volume under which error rates are not judged.
	RequestsMinimum = 20
	// ServerErrorsAttention and ServerErrorsCritical bound the share of 5xx.
	ServerErrorsAttention = 0.01
	ServerErrorsCritical  = 0.05
	// LatencySlow is the 95th percentile above which requests are slow.
	LatencySlow = 2 * time.Second
	// ChannelFailing is the share of failed deliveries of a channel that
	// makes it critical.
	ChannelFailing = 0.5
)

// Scheduler is what a collector scheduler reports.
type Scheduler struct {
	Running        bool
	LastTickAt     *time.Time
	LastRefreshErr string
	Delayed        int
}

// EvaluateScheduler judges a collector: stopped, stalled, unable to load its
// servers or running late.
func EvaluateScheduler(s Scheduler, now time.Time) Verdict {
	v := Verdict{State: Normal}
	switch {
	case !s.Running:
		v.raise(Unavailable, "stopped")
		return v
	case s.LastTickAt == nil || now.Sub(*s.LastTickAt) >= SchedulerStall:
		v.raise(Critical, "stalled")
	}
	if s.LastRefreshErr != "" {
		v.raise(Attention, "refresh_failed")
	}
	if s.Delayed > 0 {
		v.raise(Attention, "delayed")
	}
	return v
}

// EvaluateDatabase judges the database from one ping.
func EvaluateDatabase(reachable bool, latency time.Duration) Verdict {
	v := Verdict{State: Normal}
	switch {
	case !reachable:
		v.raise(Unavailable, "unreachable")
	case latency >= DatabaseCritical:
		v.raise(Critical, "slow")
	case latency >= DatabaseSlow:
		v.raise(Attention, "slow")
	}
	return v
}

// Retention is the last run of the retention job, if any.
type Retention struct {
	RanAt  time.Time
	Failed bool
}

// EvaluateRetention judges the retention job: never run, failed or late.
func EvaluateRetention(last *Retention, interval time.Duration, now time.Time) Verdict {
	v := Verdict{State: Normal}
	switch {
	case last == nil:
		v.raise(Unknown, "never_ran")
	case last.Failed:
		v.raise(Critical, "failed")
	case now.Sub(last.RanAt) > 2*interval+RetentionGrace:
		v.raise(Attention, "overdue")
	}
	return v
}

// Notifications is the state of the notification pipeline.
type Notifications struct {
	WorkersRunning bool
	// LastDispatchAt and LastSendAt are the last runs of the two loops.
	LastDispatchAt *time.Time
	LastSendAt     *time.Time
	OutboxOldest   *time.Time
	Overdue        int // deliveries due more than DeliveryOverdue ago
	Failed         int // within the window
	Exhausted      int // within the window
}

// EvaluateNotifications judges the pipeline: workers, outbox, queue and
// recent definitive failures.
func EvaluateNotifications(n Notifications, now time.Time) Verdict {
	v := Verdict{State: Normal}
	if !n.WorkersRunning {
		v.raise(Unavailable, "workers_stopped")
		return v
	}
	for _, at := range []*time.Time{n.LastDispatchAt, n.LastSendAt} {
		if at == nil || now.Sub(*at) >= WorkerStall {
			v.raise(Critical, "workers_stalled")
		}
	}
	if n.OutboxOldest != nil {
		switch age := now.Sub(*n.OutboxOldest); {
		case age >= OutboxStuck:
			v.raise(Critical, "outbox_stuck")
		case age >= OutboxLate:
			v.raise(Attention, "outbox_late")
		}
	}
	if n.Overdue > 0 {
		v.raise(Critical, "deliveries_overdue")
	}
	if n.Exhausted > 0 {
		v.raise(Attention, "deliveries_exhausted")
	}
	if n.Failed > 0 {
		v.raise(Attention, "deliveries_failed")
	}
	return v
}

// Channel is what one notification channel (webhook, push) delivered within
// the window.
type Channel struct {
	Accepted   int
	Failed     int // failed and exhausted
	Pending    int // pending and processing
	Suppressed int
}

// EvaluateChannel judges a delivery channel from its recent results. With
// nothing finished in the window its state cannot be told.
func EvaluateChannel(c Channel) Verdict {
	v := Verdict{State: Normal}
	finished := c.Accepted + c.Failed
	switch {
	case finished == 0:
		v.raise(Unknown, "no_recent_deliveries")
	case float64(c.Failed)/float64(finished) >= ChannelFailing:
		v.raise(Critical, "failing")
	case c.Failed > 0:
		v.raise(Attention, "some_failed")
	}
	if c.Suppressed > 0 {
		v.raise(Attention, "suppressed")
	}
	return v
}

// Auth is the state of sign-in.
type Auth struct {
	SSO bool
	// ProviderReady: the SSO discovery succeeded (logins can start).
	ProviderReady bool
	// RevalidationFailing counts live sessions whose last revalidation with
	// the provider failed.
	RevalidationFailing int
}

// EvaluateAuth judges sign-in. Without SSO every visitor is the default
// administrator: available, flagged as such.
func EvaluateAuth(a Auth) Verdict {
	v := Verdict{State: Normal}
	if !a.SSO {
		v.Reasons = append(v.Reasons, "no_sso")
		return v
	}
	if !a.ProviderReady {
		v.raise(Critical, "provider_unreachable")
	}
	if a.RevalidationFailing > 0 {
		v.raise(Attention, "revalidation_failing")
	}
	return v
}

// Requests summarizes the API traffic of a recent window.
type Requests struct {
	Total        int
	ServerErrors int
	P95          time.Duration
}

// EvaluateRequests judges the API from its recent server errors and
// latency. Under RequestsMinimum requests rates are not judged.
func EvaluateRequests(r Requests) Verdict {
	v := Verdict{State: Normal}
	if r.Total < RequestsMinimum {
		v.Reasons = append(v.Reasons, "low_volume")
		return v
	}
	switch rate := float64(r.ServerErrors) / float64(r.Total); {
	case rate >= ServerErrorsCritical:
		v.raise(Critical, "server_errors")
	case rate >= ServerErrorsAttention:
		v.raise(Attention, "server_errors")
	}
	if r.P95 >= LatencySlow {
		v.raise(Attention, "slow")
	}
	return v
}

// Fleet is the state of the monitored servers (not of the platform).
type Fleet struct {
	Servers        int
	Unreachable    int // unreachable and auth_error
	Degraded       int
	Paused         int // monitoring disabled on purpose
	CriticalAlerts int
	WarningAlerts  int
}

// EvaluateFleet judges the monitored environment.
func EvaluateFleet(f Fleet) Verdict {
	v := Verdict{State: Normal}
	if f.Servers == 0 {
		v.raise(Unknown, "no_servers")
		return v
	}
	if f.Paused == f.Servers {
		v.raise(Maintenance, "all_paused")
	}
	if f.Unreachable > 0 {
		v.raise(Critical, "servers_unreachable")
	}
	if f.CriticalAlerts > 0 {
		v.raise(Critical, "critical_alerts")
	}
	if f.Degraded > 0 {
		v.raise(Attention, "servers_degraded")
	}
	if f.WarningAlerts > 0 {
		v.raise(Attention, "warning_alerts")
	}
	return v
}
