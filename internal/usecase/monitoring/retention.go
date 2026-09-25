package monitoring

import (
	"context"
	"sync"
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

// Retention prunes history periodically. Metrics, events and notification
// deliveries have separate windows; open incidents, open alerts and
// deliveries still pending are never removed.
type Retention struct {
	Collections port.CollectionRepository
	Incidents   port.IncidentRepository
	Alerts      port.AlertRepository
	Audit       port.AuditRepository
	Containers  port.ContainerRepository
	Deliveries  port.DeliveryRepository
	// Settings gives the windows and the run interval, read at each run.
	Settings port.Settings
	Log      port.Logger
	Now      func() time.Time
	// Tick is how often the interval is checked; defaults to a minute, the
	// shortest interval allowed.
	Tick time.Duration

	mu   sync.Mutex
	last *RetentionReport
}

// RetentionReport is the result of one run.
type RetentionReport struct {
	RanAt       time.Time `json:"ran_at"`
	Collections int64     `json:"collections"`
	Incidents   int64     `json:"incidents"`
	Alerts      int64     `json:"alerts"`
	AuditEvents int64     `json:"audit_events"`
	// ContainerSamples and ContainerEvents also count removed containers
	// pruned with their events.
	ContainerSamples int64 `json:"container_samples"`
	ContainerEvents  int64 `json:"container_events"`
	// Deliveries are finished notification deliveries, with their attempts.
	Deliveries int64  `json:"deliveries"`
	Error      string `json:"error,omitempty"`
}

// Start runs retention now and then every cleanup interval, until ctx is
// done. The interval is checked at every tick, so a change applies without
// waiting out the previous one.
func (r *Retention) Start(ctx context.Context) {
	tick := r.Tick
	if tick <= 0 {
		tick = time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	last := r.RunOnce(ctx).RanAt
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if r.Now().Sub(last) >= r.Settings.Current().Retention.CleanupInterval {
				last = r.RunOnce(ctx).RanAt
			}
		}
	}
}

// RunOnce prunes everything older than the configured windows.
func (r *Retention) RunOnce(ctx context.Context) RetentionReport {
	now := r.Now()
	rep := RetentionReport{RanAt: now}
	w := r.Settings.Current().Retention
	metricsCut, eventsCut := now.Add(-w.Metrics), now.Add(-w.Events)
	var err error
	if rep.Collections, err = r.Collections.DeleteBefore(ctx, metricsCut); err == nil {
		if rep.Incidents, err = r.Incidents.DeleteResolvedBefore(ctx, eventsCut); err == nil {
			if rep.Alerts, err = r.Alerts.DeleteResolvedBefore(ctx, eventsCut); err == nil {
				if rep.AuditEvents, err = r.Audit.DeleteBefore(ctx, eventsCut); err == nil {
					if rep.ContainerSamples, err = r.Containers.DeleteSamplesBefore(ctx, metricsCut); err == nil {
						if rep.ContainerEvents, err = r.Containers.DeleteEventsBefore(ctx, eventsCut); err == nil {
							rep.Deliveries, err = r.Deliveries.DeleteFinishedBefore(ctx, now.Add(-w.Deliveries))
						}
					}
				}
			}
		}
	}
	if err != nil && ctx.Err() == nil {
		rep.Error = "retention run failed"
		r.Log.WithError(err).Error("retention")
	} else if rep.Collections+rep.Incidents+rep.Alerts+rep.AuditEvents+rep.ContainerSamples+rep.ContainerEvents+rep.Deliveries > 0 {
		r.Log.WithFields(map[string]any{
			"collections": rep.Collections, "incidents": rep.Incidents,
			"alerts": rep.Alerts, "audit_events": rep.AuditEvents,
			"container_samples": rep.ContainerSamples, "container_events": rep.ContainerEvents,
			"deliveries": rep.Deliveries,
		}).Info("retention pruned history")
	}
	r.mu.Lock()
	r.last = &rep
	r.mu.Unlock()
	return rep
}

// Last returns the last run, if any.
func (r *Retention) Last() *RetentionReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}
