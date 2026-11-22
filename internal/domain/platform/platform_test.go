package platform

import (
	"slices"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time {
	t := now.Add(-d)
	return &t
}

func check(t *testing.T, name string, got Verdict, want State, reasons ...string) {
	t.Helper()
	if got.State != want {
		t.Errorf("%s: state %s, want %s (reasons %v)", name, got.State, want, got.Reasons)
	}
	for _, r := range reasons {
		if !slices.Contains(got.Reasons, r) {
			t.Errorf("%s: reasons %v lack %q", name, got.Reasons, r)
		}
	}
}

func TestWorst_OrdersUnknownAboveNormalAndBelowAttention(t *testing.T) {
	if Worst() != Normal || Worst(Normal, Maintenance) != Maintenance || Worst(Maintenance, Unknown) != Unknown ||
		Worst(Unknown, Attention) != Attention || Worst(Unavailable, Critical) != Unavailable {
		t.Fatal("unexpected order of states")
	}
}

func TestEvaluateScheduler(t *testing.T) {
	check(t, "stopped", EvaluateScheduler(Scheduler{}, now), Unavailable, "stopped")
	check(t, "never ticked", EvaluateScheduler(Scheduler{Running: true}, now), Critical, "stalled")
	check(t, "stalled", EvaluateScheduler(Scheduler{
		Running:    true,
		LastTickAt: ago(SchedulerStall),
	}, now), Critical, "stalled")
	check(t, "late", EvaluateScheduler(Scheduler{
		Running:    true,
		LastTickAt: ago(time.Second),
		Delayed:    2,
	}, now), Attention, "delayed")
	check(t, "refresh failed", EvaluateScheduler(Scheduler{
		Running:        true,
		LastTickAt:     ago(time.Second),
		LastRefreshErr: "could not load servers",
	}, now), Attention, "refresh_failed")
	check(t, "working", EvaluateScheduler(Scheduler{
		Running:    true,
		LastTickAt: ago(time.Second),
	}, now), Normal)
}

func TestEvaluateDatabase(t *testing.T) {
	check(t, "down", EvaluateDatabase(false, 0), Unavailable, "unreachable")
	check(t, "very slow", EvaluateDatabase(true, DatabaseCritical), Critical, "slow")
	check(t, "slow", EvaluateDatabase(true, DatabaseSlow), Attention, "slow")
	check(t, "fast", EvaluateDatabase(true, 3*time.Millisecond), Normal)
}

func TestEvaluateRetention(t *testing.T) {
	check(t, "never ran", EvaluateRetention(nil, time.Hour, now), Unknown, "never_ran")
	check(t, "failed", EvaluateRetention(&Retention{
		RanAt:  *ago(time.Minute),
		Failed: true,
	}, time.Hour, now), Critical, "failed")
	check(t, "overdue", EvaluateRetention(&Retention{RanAt: *ago(2*time.Hour + RetentionGrace + time.Second)}, time.Hour, now),
		Attention, "overdue")
	check(t, "on time", EvaluateRetention(&Retention{RanAt: *ago(time.Hour)}, time.Hour, now), Normal)
}

func TestEvaluateNotifications(t *testing.T) {
	fresh := Notifications{
		WorkersRunning: true,
		LastDispatchAt: ago(time.Second),
		LastSendAt:     ago(time.Second),
	}
	check(t, "healthy", EvaluateNotifications(fresh, now), Normal)
	check(t, "stopped", EvaluateNotifications(Notifications{}, now), Unavailable, "workers_stopped")

	stalled := fresh
	stalled.LastSendAt = ago(WorkerStall)
	check(t, "stalled sender", EvaluateNotifications(stalled, now), Critical, "workers_stalled")

	late := fresh
	late.OutboxOldest = ago(OutboxLate)
	check(t, "outbox late", EvaluateNotifications(late, now), Attention, "outbox_late")
	late.OutboxOldest = ago(OutboxStuck)
	check(t, "outbox stuck", EvaluateNotifications(late, now), Critical, "outbox_stuck")

	queue := fresh
	queue.Overdue = 1
	check(t, "overdue", EvaluateNotifications(queue, now), Critical, "deliveries_overdue")

	failures := fresh
	failures.Failed, failures.Exhausted = 1, 2
	check(t, "failures", EvaluateNotifications(failures, now), Attention, "deliveries_failed", "deliveries_exhausted")
}

func TestEvaluateChannel_IsUnknownWithoutRecentResults(t *testing.T) {
	check(t, "idle", EvaluateChannel(Channel{}), Unknown, "no_recent_deliveries")
	check(t, "only pending", EvaluateChannel(Channel{Pending: 3}), Unknown, "no_recent_deliveries")
	check(t, "failing", EvaluateChannel(Channel{
		Accepted: 1,
		Failed:   1,
	}), Critical, "failing")
	check(t, "some failed", EvaluateChannel(Channel{
		Accepted: 9,
		Failed:   1,
	}), Attention, "some_failed")
	check(t, "suppressed", EvaluateChannel(Channel{
		Accepted:   3,
		Suppressed: 1,
	}), Attention, "suppressed")
	check(t, "delivering", EvaluateChannel(Channel{Accepted: 5}), Normal)
}

func TestEvaluateAuth(t *testing.T) {
	check(t, "no sso", EvaluateAuth(Auth{}), Normal, "no_sso")
	check(t, "provider down", EvaluateAuth(Auth{SSO: true}), Critical, "provider_unreachable")
	check(t, "revalidation", EvaluateAuth(Auth{
		SSO:                 true,
		ProviderReady:       true,
		RevalidationFailing: 2,
	}), Attention,
		"revalidation_failing")
	check(t, "sso ok", EvaluateAuth(Auth{
		SSO:           true,
		ProviderReady: true,
	}), Normal)
}

func TestEvaluateRequests(t *testing.T) {
	check(t, "low volume", EvaluateRequests(Requests{
		Total:        RequestsMinimum - 1,
		ServerErrors: 10,
	}), Normal, "low_volume")
	check(t, "errors", EvaluateRequests(Requests{
		Total:        100,
		ServerErrors: 5,
	}), Critical, "server_errors")
	check(t, "some errors", EvaluateRequests(Requests{
		Total:        100,
		ServerErrors: 1,
	}), Attention, "server_errors")
	check(t, "slow", EvaluateRequests(Requests{
		Total: 100,
		P95:   LatencySlow,
	}), Attention, "slow")
	check(t, "fine", EvaluateRequests(Requests{
		Total: 100,
		P95:   40 * time.Millisecond,
	}), Normal)
}

func TestEvaluateFleet(t *testing.T) {
	check(t, "empty", EvaluateFleet(Fleet{}), Unknown, "no_servers")
	check(t, "all paused", EvaluateFleet(Fleet{
		Servers: 3,
		Paused:  3,
	}), Maintenance, "all_paused")
	check(t, "down", EvaluateFleet(Fleet{
		Servers:     3,
		Unreachable: 1,
	}), Critical, "servers_unreachable")
	check(t, "critical alert", EvaluateFleet(Fleet{
		Servers:        3,
		CriticalAlerts: 1,
	}), Critical, "critical_alerts")
	check(t, "degraded", EvaluateFleet(Fleet{
		Servers:       3,
		Degraded:      1,
		WarningAlerts: 1,
	}), Attention,
		"servers_degraded", "warning_alerts")
	check(t, "fine", EvaluateFleet(Fleet{
		Servers: 3,
		Paused:  1,
	}), Normal)
}
