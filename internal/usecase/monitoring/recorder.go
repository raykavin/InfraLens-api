package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// Attempt is the raw outcome of one collection.
type Attempt struct {
	ServerID   uint
	StartedAt  time.Time
	FinishedAt time.Time
	Snapshot   dm.Snapshot
	Err        error
}

// Recorder stores a collection and applies its consequences in one short
// transaction. It never performs SSH while the transaction is open.
type Recorder struct {
	Statuses    port.StatusRepository
	Collections port.CollectionRepository
	Incidents   port.IncidentRepository
	Alerts      port.AlertRepository
	Tx          port.TransactionRunner
	Evaluator   *dm.Evaluator
	Events      port.EventPublisher
	// Settings gives the criteria and thresholds, read at each collection
	// with the server's exceptions applied.
	Settings port.Settings
	// Filesystem filter.
	ExcludeTypes    []string
	ExcludePrefixes []string

	mu sync.Mutex
	// recoveringSince is the first success after an outage, used as the
	// incident end once recovery is confirmed. Lost on restart: the end
	// then falls back to the confirming collection.
	recoveringSince map[uint]time.Time
}

// Record persists the attempt and updates status, incidents and alerts.
func (r *Recorder) Record(ctx context.Context, a Attempt) error {
	result, category := classify(a)
	v := r.Settings.Current().For(a.ServerID)
	criteria := dm.Criteria{
		ConfirmFailures:    v.Monitoring.ConfirmFailures,
		RecoverySuccesses:  v.Monitoring.RecoverySuccesses,
		PartialCollections: v.Alerts.PartialCollections,
	}
	var alertChanged, incidentChanged bool
	err := r.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		st, err := r.Statuses.Get(ctx, a.ServerID)
		if err != nil {
			return err
		}
		col := r.buildCollection(a, st, result, category)
		incidentID := st.OpenIncidentID
		decision := dm.Observe(st, dm.Observation{
			At:       a.StartedAt,
			Result:   result,
			Category: category,
		}, criteria)
		if result != vo.ResultFailure {
			applySample(st, col, a.Snapshot)
		}
		r.trackRecovery(a.ServerID, result, incidentID != nil, st.ConsecutiveSuccesses, a.StartedAt)

		if incidentChanged, err = r.applyIncident(ctx, st, decision, incidentID, category, a.StartedAt); err != nil {
			return err
		}
		if alertChanged, err = r.applyAlerts(ctx, st, col, result, a.StartedAt, v); err != nil {
			return err
		}
		if err := r.Collections.Insert(ctx, col); err != nil {
			return err
		}
		return r.Statuses.Save(ctx, st)
	})
	if err != nil {
		return fmt.Errorf("record collection of server %d: %w", a.ServerID, err)
	}
	now := a.FinishedAt
	r.Events.Publish(port.Event{
		Type:     port.EventCollection,
		ServerID: a.ServerID,
		At:       now,
	})
	if incidentChanged {
		r.Events.Publish(port.Event{
			Type:     port.EventIncidentChanged,
			ServerID: a.ServerID,
			At:       now,
		})
	}
	if alertChanged {
		r.Events.Publish(port.Event{
			Type:     port.EventAlertChanged,
			ServerID: a.ServerID,
			At:       now,
		})
	}
	return nil
}

func classify(a Attempt) (vo.CollectionResult, vo.ErrorCategory) {
	switch {
	case a.Err != nil && a.Snapshot.Empty():
		return vo.ResultFailure, port.CategoryOf(a.Err)
	case len(a.Snapshot.Missing) > 0:
		return vo.ResultPartial, vo.ErrNone
	}
	return vo.ResultSuccess, vo.ErrNone
}

// buildCollection computes metrics (CPU from the previous counters kept
// in the status) and rolls the CPU counters forward.
func (r *Recorder) buildCollection(a Attempt, st *entity.ServerStatus, result vo.CollectionResult, category vo.ErrorCategory) *entity.Collection {
	s := a.Snapshot
	col := &entity.Collection{
		ServerID:      a.ServerID,
		StartedAt:     a.StartedAt,
		FinishedAt:    a.FinishedAt,
		DurationMS:    a.FinishedAt.Sub(a.StartedAt).Milliseconds(),
		Result:        result,
		ErrorCategory: category,
		ErrorMessage:  category.Message(),
		Missing:       vo.NormalizeTags(s.Missing),
		CPUCount:      s.CPUCount,
		UptimeSeconds: s.UptimeSeconds,
	}
	if s.CPU != nil {
		var prev *dm.CPUCounters
		if st.PrevCPUTotal != nil && st.PrevCPUIdle != nil {
			prev = &dm.CPUCounters{
				Total: *st.PrevCPUTotal,
				Idle:  *st.PrevCPUIdle,
			}
		}
		col.CPUPercent = dm.CPUPercent(prev, st.PrevBootTime, *s.CPU, s.BootTime)
		if prev != nil && st.PrevCPUIowait != nil {
			prev.Iowait = *st.PrevCPUIowait
			col.CPUIowait = dm.IowaitPercent(prev, st.PrevBootTime, *s.CPU, s.BootTime)
		}
		st.PrevCPUTotal, st.PrevCPUIdle, st.PrevBootTime = &s.CPU.Total, &s.CPU.Idle, s.BootTime
		st.PrevCPUIowait = &s.CPU.Iowait
	}
	r.applyIO(st, col, s)
	if s.Load != nil {
		col.Load1, col.Load5, col.Load15 = &s.Load[0], &s.Load[1], &s.Load[2]
	}
	if s.Memory != nil {
		used, pct := dm.MemoryUsage(*s.Memory)
		col.MemTotalBytes, col.MemUsedBytes, col.MemAvailBytes, col.MemPercent = &s.Memory.Total, &used, &s.Memory.Available, pct
	}
	if s.Swap != nil {
		used, pct := dm.SwapUsage(*s.Swap)
		col.SwapTotalBytes, col.SwapUsedBytes, col.SwapPercent = &s.Swap.Total, &used, pct
	}
	for _, f := range dm.FilterFilesystems(s.Filesystems, r.ExcludeTypes, r.ExcludePrefixes) {
		col.Filesystems = append(col.Filesystems, entity.FilesystemSample{
			ServerID:      a.ServerID,
			CollectedAt:   a.StartedAt,
			Device:        f.Device,
			MountPoint:    f.MountPoint,
			FSType:        f.FSType,
			SizeBytes:     f.SizeBytes,
			UsedBytes:     f.UsedBytes,
			AvailBytes:    f.AvailBytes,
			UsedPercent:   dm.DiskPercent(f),
			InodesTotal:   f.InodesTotal,
			InodesUsed:    f.InodesUsed,
			InodesFree:    f.InodesFree,
			InodesPercent: dm.InodePercent(f),
		})
	}
	return col
}

// applyIO turns the disk and network counters into rates against the
// baseline kept in the status, and rolls the baseline forward. A corrupt
// baseline is dropped: the next reading starts a new one.
func (r *Recorder) applyIO(st *entity.ServerStatus, col *entity.Collection, s dm.Snapshot) {
	if s.Disks == nil && s.Interfaces == nil {
		return
	}
	var prev *dm.IOBaseline
	if len(st.PrevIO) > 0 {
		var b dm.IOBaseline
		if json.Unmarshal(st.PrevIO, &b) == nil {
			prev = &b
		}
	}
	disks, nets, next := dm.IORates(prev, s)
	for _, d := range disks {
		col.Disks = append(col.Disks, entity.DiskIOSample{
			ServerID:     col.ServerID,
			CollectedAt:  col.StartedAt,
			Device:       d.Device,
			ReadRate:     d.ReadRate,
			WriteRate:    d.WriteRate,
			ReadOpsRate:  d.ReadOpsRate,
			WriteOpsRate: d.WriteOpsRate,
		})
	}
	for _, n := range nets {
		col.Interfaces = append(col.Interfaces, entity.NetSample{
			ServerID:    col.ServerID,
			CollectedAt: col.StartedAt,
			Interface:   n.Interface,
			RxRate:      n.RxRate,
			TxRate:      n.TxRate,
			RxErrors:    n.RxErrors,
			TxErrors:    n.TxErrors,
			RxDrops:     n.RxDrops,
			TxDrops:     n.TxDrops,
		})
	}
	if next != nil {
		if b, err := json.Marshal(next); err == nil {
			st.PrevIO = b
		}
	}
}

// applySample refreshes the latest-sample summary. Metrics missing from a
// partial sample keep their previous value (the UI flags staleness from
// LastSampleAt and the collection result).
func applySample(st *entity.ServerStatus, col *entity.Collection, s dm.Snapshot) {
	at := col.StartedAt
	st.LastSampleAt = &at
	if col.CPUPercent != nil || s.CPU != nil {
		st.CPUPercent = col.CPUPercent
	}
	if col.MemPercent != nil {
		st.MemoryPercent = col.MemPercent
	}
	if s.Swap != nil {
		st.SwapPercent = col.SwapPercent
	}
	if col.Load1 != nil {
		st.Load1, st.Load5, st.Load15 = col.Load1, col.Load5, col.Load15
	}
	if s.CPU != nil {
		st.IowaitPercent = col.CPUIowait
	}
	if col.MemTotalBytes != nil {
		st.MemTotalBytes, st.MemAvailBytes = col.MemTotalBytes, col.MemAvailBytes
	}
	if s.Swap != nil {
		st.SwapTotalBytes, st.SwapUsedBytes = col.SwapTotalBytes, col.SwapUsedBytes
	}
	if s.BootTime != nil {
		bt := time.Unix(*s.BootTime, 0).UTC()
		st.BootTime = &bt
	}
	st.LastDurationMS = &col.DurationMS
	if col.CPUCount != nil {
		st.CPUCount = col.CPUCount
	}
	if col.UptimeSeconds != nil {
		st.UptimeSeconds = col.UptimeSeconds
	}
	if len(col.Filesystems) > 0 {
		fullest := col.Filesystems[0]
		for _, f := range col.Filesystems[1:] {
			if f.UsedPercent > fullest.UsedPercent {
				fullest = f
			}
		}
		st.DiskMaxPercent, st.DiskMaxMount, st.DiskMaxAvailBytes = &fullest.UsedPercent, fullest.MountPoint, &fullest.AvailBytes
	}
	if s.System.Hostname != "" {
		st.Hostname = s.System.Hostname
	}
	if s.System.OSName != "" {
		st.OSName = s.System.OSName
	}
	if s.System.Kernel != "" {
		st.KernelVersion = s.System.Kernel
	}
	if s.System.Architecture != "" {
		st.Architecture = s.System.Architecture
	}
}

func (r *Recorder) trackRecovery(serverID uint, result vo.CollectionResult, incidentOpen bool, successes int, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recoveringSince == nil {
		r.recoveringSince = map[uint]time.Time{}
	}
	switch {
	case result == vo.ResultFailure || !incidentOpen:
		delete(r.recoveringSince, serverID)
	case successes == 1:
		r.recoveringSince[serverID] = at
	}
}

func (r *Recorder) recoveryStart(serverID uint, fallback time.Time) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.recoveringSince[serverID]
	delete(r.recoveringSince, serverID)
	if !ok {
		return fallback
	}
	return t
}

func (r *Recorder) applyIncident(ctx context.Context, st *entity.ServerStatus, d dm.Decision, openID *uint,
	category vo.ErrorCategory, at time.Time) (bool, error) {
	switch {
	case d.OpenIncident:
		inc := &entity.Incident{
			ServerID:       st.ServerID,
			Status:         entity.IncidentOpen,
			Cause:          category,
			LastSuccessAt:  st.LastSuccessAt,
			FirstFailureAt: *st.FirstFailureAt,
			ConfirmedAt:    at,
			FailureCount:   st.ConsecutiveFailures,
		}
		err := r.Incidents.Create(ctx, inc)
		if errors.Is(err, errs.ErrConflict) {
			// An open incident already exists (status row lost or reset):
			// adopt it instead of duplicating.
			existing, gerr := r.Incidents.GetOpen(ctx, st.ServerID)
			if gerr != nil {
				return false, gerr
			}
			existing.FailureCount++
			inc, err = existing, r.Incidents.Update(ctx, existing)
		}
		if err != nil {
			return false, err
		}
		st.OpenIncidentID = &inc.ID
		return true, nil
	case d.CountFailure && openID != nil:
		inc, err := r.Incidents.GetByID(ctx, *openID)
		if errors.Is(err, errs.ErrNotFound) {
			st.OpenIncidentID = nil // removed meanwhile; reconfirm from scratch
			return false, nil
		}
		if err != nil {
			return false, err
		}
		inc.FailureCount++
		return true, r.Incidents.Update(ctx, inc)
	case d.ResolveIncident && openID != nil:
		inc, err := r.Incidents.GetByID(ctx, *openID)
		if errors.Is(err, errs.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		end := r.recoveryStart(st.ServerID, at)
		inc.Status, inc.EndedAt, inc.Resolution = entity.IncidentResolved, &end, entity.ResolutionRecovered
		return true, r.Incidents.Update(ctx, inc)
	}
	return false, nil
}

func (r *Recorder) applyAlerts(ctx context.Context, st *entity.ServerStatus, col *entity.Collection,
	result vo.CollectionResult, at time.Time, v ds.Values) (bool, error) {
	open, err := openAlerts(ctx, r.Alerts, st.ServerID, false)
	if err != nil {
		return false, err
	}
	current := map[string]vo.Severity{}
	for _, a := range open {
		current[string(a.Kind)+"|"+a.Resource] = a.Severity
	}
	readings := alertReadings(st, col, result, current, v)
	mounts := map[string]bool{}
	for _, f := range col.Filesystems {
		mounts[f.MountPoint] = true
	}
	resolveAbsent := func(a entity.Alert) bool {
		// A filesystem gone from a complete sample is no longer a condition.
		return result == vo.ResultSuccess && (a.Kind == vo.AlertDisk || a.Kind == vo.AlertInodes) && !mounts[a.Resource]
	}
	changes := r.Evaluator.Evaluate(st.ServerID, open, readings, resolveAbsent)
	return persistAlertChanges(ctx, r.Alerts, st.ServerID, open, changes, at)
}

// persistAlertChanges applies evaluator changes to the open alerts of a
// server (shared by host and Docker monitoring) and reports whether any
// alert changed state.
func persistAlertChanges(ctx context.Context, alerts port.AlertRepository, serverID uint, open []entity.Alert,
	changes []dm.Change, at time.Time) (bool, error) {
	byKey := map[string]*entity.Alert{}
	for i := range open {
		byKey[string(open[i].Kind)+"|"+open[i].Resource] = &open[i]
	}
	changed := false
	for _, c := range changes {
		key := string(c.Kind) + "|" + c.Resource
		if c.Event == entity.AlertEventOpened {
			a := &entity.Alert{
				ServerID:   serverID,
				Kind:       c.Kind,
				Resource:   c.Resource,
				Severity:   c.To,
				Status:     entity.AlertOpen,
				Value:      c.Value,
				Threshold:  c.Threshold,
				Message:    c.Message,
				OpenedAt:   at,
				LastSeenAt: at,
			}
			if err := alerts.Create(ctx, a); err != nil {
				return false, err
			}
			if err := addAlertEvent(ctx, alerts, a, c.Event, at); err != nil {
				return false, err
			}
			changed = true
			continue
		}
		a, ok := byKey[key]
		if !ok {
			continue
		}
		a.Value, a.LastSeenAt = c.Value, at
		if c.Message != "" {
			a.Message = c.Message
		}
		if c.Event != dm.EventSeen {
			changed = true
			if c.Event == entity.AlertEventResolved {
				a.Status, a.ResolvedAt, a.Resolution = entity.AlertResolved, &at, entity.ResolutionRecovered
			} else {
				a.Severity, a.Threshold = c.To, c.Threshold
			}
			if err := addAlertEvent(ctx, alerts, a, c.Event, at); err != nil {
				return false, err
			}
		}
		if err := alerts.Update(ctx, a); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// openAlerts lists the open alerts of one monitoring side (host or
// Docker), so each recorder only evaluates its own conditions.
func openAlerts(ctx context.Context, alerts port.AlertRepository, serverID uint, dockerSide bool) ([]entity.Alert, error) {
	all, err := alerts.ListOpen(ctx, serverID)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, a := range all {
		if a.Kind.IsDocker() == dockerSide {
			out = append(out, a)
		}
	}
	return out, nil
}

func addAlertEvent(ctx context.Context, alerts port.AlertRepository, a *entity.Alert, event string, at time.Time) error {
	return alerts.AddEvent(ctx, &entity.AlertEvent{
		AlertID:    a.ID,
		Event:      event,
		Severity:   a.Severity,
		Value:      a.Value,
		Threshold:  a.Threshold,
		OccurredAt: at,
	})
}

// alertReadings evaluates every alert condition present in this collection.
func alertReadings(st *entity.ServerStatus, col *entity.Collection, result vo.CollectionResult,
	current map[string]vo.Severity, cfg ds.Values) []dm.Reading {
	var out []dm.Reading
	thresholds := cfg.Alerts.Thresholds()
	resource := func(kind vo.AlertKind, res, label string, v *float64) {
		if v == nil {
			return
		}
		t := thresholds[kind]
		sev := dm.Classify(*v, t, cfg.Alerts.Hysteresis, current[string(kind)+"|"+res])
		th := t.Warning
		if sev == vo.SeverityCritical {
			th = t.Critical
		}
		out = append(out, dm.Reading{
			Kind:      kind,
			Resource:  res,
			Value:     *v,
			Target:    sev,
			Threshold: th,
			Message:   fmt.Sprintf("%s at %.1f%% (threshold %.0f%%)", label, *v, th),
		})
	}
	if result != vo.ResultFailure {
		resource(vo.AlertCPU, "", "CPU usage", col.CPUPercent)
		resource(vo.AlertMemory, "", "Memory usage", col.MemPercent)
		resource(vo.AlertSwap, "", "Swap usage", col.SwapPercent)
		for _, f := range col.Filesystems {
			resource(vo.AlertDisk, f.MountPoint, "Disk usage of "+f.MountPoint, &f.UsedPercent)
			resource(vo.AlertInodes, f.MountPoint, "Inode usage of "+f.MountPoint, f.InodesPercent)
		}
	}

	unavailable := vo.SeverityNone
	if st.OpenIncidentID != nil {
		unavailable = vo.SeverityCritical
	}
	out = append(out, dm.Reading{
		Kind:      vo.AlertUnavailable,
		Value:     float64(st.ConsecutiveFailures),
		Threshold: float64(cfg.Monitoring.ConfirmFailures),
		Target:    unavailable,
		Immediate: true,
		Message:   fmt.Sprintf("Unavailable: %d consecutive failed collections (%s)", st.ConsecutiveFailures, st.LastErrorCategory),
	})
	if result != vo.ResultFailure {
		target := vo.SeverityNone
		if st.ConsecutivePartials >= cfg.Alerts.PartialCollections {
			target = vo.SeverityWarning
		}
		out = append(out, dm.Reading{
			Kind:      vo.AlertCollectionFailure,
			Value:     float64(st.ConsecutivePartials),
			Threshold: float64(cfg.Alerts.PartialCollections),
			Target:    target,
			Immediate: true,
			Message:   fmt.Sprintf("%d consecutive partial collections (missing: %v)", st.ConsecutivePartials, []string(col.Missing)),
		})
	}
	return out
}
