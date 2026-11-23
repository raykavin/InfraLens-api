package presentation

import (
	"time"

	domain "github.com/raykavin/infra-lens/internal/domain/platform"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/platform"
)

func verdict(v domain.Verdict) dto.PlatformVerdict {
	reasons := v.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	return dto.PlatformVerdict{
		State:   string(v.State),
		Reasons: reasons,
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func requestMinute(m port.RequestMinute) dto.PlatformRequestMinute {
	return dto.PlatformRequestMinute{
		At:           m.At,
		Requests:     m.Requests,
		ClientErrors: m.ClientErrors,
		ServerErrors: m.ServerErrors,
		AvgMS:        ms(m.Average),
		P95MS:        ms(m.P95),
	}
}

// PlatformStatus maps the operations view.
func PlatformStatus(s *platform.Status) dto.PlatformStatus {
	out := dto.PlatformStatus{
		GeneratedAt: s.GeneratedAt,
		State:       string(s.Platform.State),
		Problems:    make([]dto.PlatformProblem, 0, len(s.Problems)),
	}
	for _, p := range s.Problems {
		out.Problems = append(out.Problems, dto.PlatformProblem{
			Component: p.Component,
			PlatformVerdict: verdict(domain.Verdict{
				State:   p.State,
				Reasons: p.Reasons,
			}),
		})
	}

	a := s.Application
	out.Application = dto.PlatformApplication{
		PlatformVerdict:  verdict(a.Verdict),
		Version:          a.Version,
		StartedAt:        a.StartedAt,
		UptimeSeconds:    int64(s.GeneratedAt.Sub(a.StartedAt).Seconds()),
		Goroutines:       a.Runtime.Goroutines,
		MemoryBytes:      a.Runtime.MemoryBytes,
		HeapBytes:        a.Runtime.HeapBytes,
		CPUs:             a.Runtime.CPUs,
		EventSubscribers: a.EventSubscribers,
	}

	r := s.Requests
	out.Requests = dto.PlatformRequests{
		PlatformVerdict: verdict(r.Verdict),
		Since:           r.Since,
		WindowMinutes:   platform.RequestWindow,
		Window:          requestMinute(r.Window),
		Minutes:         Map(r.Minutes, requestMinute),
	}

	d := s.Database
	out.Database = dto.PlatformDatabase{
		PlatformVerdict: verdict(d.Verdict),
		Reachable:       d.Reachable,
		LatencyMS:       ms(d.Latency),
		OpenConnections: d.Open,
		InUse:           d.InUse,
		Idle:            d.Idle,
		WaitCount:       d.WaitCount,
		WaitMS:          ms(d.WaitDuration),
	}

	out.Collectors = Map(s.Collectors, func(c platform.Collector) dto.PlatformCollector {
		return dto.PlatformCollector{
			ID:              c.ID,
			PlatformVerdict: verdict(c.Verdict),
			Running:         c.Running,
			StartedAt:       c.StartedAt,
			LastTickAt:      c.LastTickAt,
			LastRefreshAt:   c.LastRefreshAt,
			Servers:         c.Servers,
			InFlight:        c.InFlight,
			Delayed:         c.Delayed,
			Completed:       c.Completed,
			Errors:          c.Errors,
			MaxConcurrent:   c.MaxConcurrent,
			IntervalSeconds: c.IntervalSeconds,
		}
	})

	n := s.Notifications
	out.Notifications = dto.PlatformNotifications{
		PlatformVerdict: verdict(n.Verdict),
		WorkersRunning:  n.Workers.Running,
		Workers:         n.Workers.Workers,
		LastDispatchAt:  n.Workers.LastDispatchAt,
		LastSendAt:      n.Workers.LastSendAt,
		WindowHours:     int(platform.RecentWindow.Hours()),
		ByStatus:        n.ByStatus,
		Channels: Map(n.Channels, func(c platform.Channel) dto.PlatformChannel {
			return dto.PlatformChannel{
				ID:              c.ID,
				PlatformVerdict: verdict(c.Verdict),
				Accepted:        c.Counts.Accepted,
				Failed:          c.Counts.Failed,
				Pending:         c.Counts.Pending,
				Suppressed:      c.Counts.Suppressed,
			}
		}),
	}
	if q := n.Queue; q != nil {
		out.Notifications.Queue = &dto.PlatformNotificationQueue{
			Outbox:         q.Outbox,
			OutboxOldestAt: q.OutboxOldest,
			Queued:         q.Queued,
			Overdue:        q.Overdue,
		}
	}

	rt := s.Retention
	out.Retention = dto.PlatformRetention{
		PlatformVerdict: verdict(rt.Verdict),
		IntervalSeconds: rt.Interval.Seconds(),
	}
	if l := rt.LastRun; l != nil {
		out.Retention.LastRunAt, out.Retention.Removed, out.Retention.Failed = &l.RanAt, l.Removed, l.Failed
	}

	au := s.Auth
	out.Auth = dto.PlatformAuth{
		PlatformVerdict: verdict(au.Verdict),
		SSO:             au.SSO,
		ProviderReady:   au.ProviderReady,
	}
	if c := au.Sessions; c != nil {
		out.Auth.ActiveSessions, out.Auth.RevalidationFailing = &c.Active, &c.RevalidationFailing
	}

	k := s.KeyOperations
	out.KeyOperations = dto.PlatformKeyOperations{
		Running:   k.Running,
		Succeeded: k.Succeeded,
		Failed:    k.Failed,
	}

	out.Fleet = dto.PlatformFleet{PlatformVerdict: verdict(s.Fleet.Verdict)}
	if o := s.Fleet.Overview; o != nil {
		f := &out.Fleet
		f.Servers, f.ByState, f.OpenIncidents = &o.Servers, o.ByState, &o.OpenIncidents
		f.OldestIncidentAt, f.LastCollectionAt = o.OldestIncidentAt, o.LastCollectionAt
		f.Alerts = &dto.PlatformAlertCounts{
			Warning:  o.Alerts.Warning,
			Critical: o.Alerts.Critical,
		}
		c := o.Containers
		f.Containers = &dto.PlatformContainerCounts{
			Total:     c.Total,
			Running:   c.Running,
			Stopped:   c.Stopped,
			Unhealthy: c.Unhealthy,
		}
	}

	af := s.AuditFailures
	out.AuditFailures = dto.PlatformAuditFailures{
		Known:       af.Known,
		WindowHours: int(platform.RecentWindow.Hours()),
		Total:       af.Total,
		Operations: Map(af.Operations, func(o port.OperationCount) dto.PlatformOperationCount {
			return dto.PlatformOperationCount{
				Operation: o.Operation,
				Count:     o.N,
				LastAt:    o.LastAt,
			}
		}),
	}
	return out
}
