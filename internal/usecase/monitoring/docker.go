package monitoring

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/docker"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
)

// DockerAttempt is the raw outcome of one Docker collection.
type DockerAttempt struct {
	ServerID   uint
	StartedAt  time.Time
	FinishedAt time.Time
	Snapshot   docker.Snapshot
	Err        error
}

// DockerRunner collects the containers of one server through its SSH
// access, outside any transaction, and hands the outcome to the
// DockerRecorder. It runs in its own scheduler, so a slow or broken Docker
// never delays host collections.
type DockerRunner struct {
	Servers      port.ServerRepository
	Creds        *credential.Service
	Collector    port.DockerCollector
	Recorder     *DockerRecorder
	Now          func() time.Time
	WriteTimeout time.Duration
}

// Collect runs one Docker collection. It returns nil when Docker
// monitoring is off and does not record attempts interrupted by shutdown.
func (r *DockerRunner) Collect(ctx context.Context, serverID uint) error {
	srv, err := r.Servers.GetByID(ctx, serverID)
	if err != nil {
		return err
	}
	if !srv.IsDockerMonitored() {
		return nil
	}
	a := DockerAttempt{
		ServerID:  serverID,
		StartedAt: r.Now(),
	}
	target, auth, observed, err := sshAccess(r.Creds, srv)
	if err != nil {
		return err
	}
	if a.Err = observed; observed == nil {
		a.Snapshot, a.Err = r.Collector.CollectDocker(ctx, target, auth)
		clear(auth.PrivateKeyPEM)
	}
	a.FinishedAt = r.Now()
	if ctx.Err() != nil && errors.Is(context.Cause(ctx), errShutdown) {
		return nil
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.WriteTimeout)
	defer cancel()
	return r.Recorder.Record(wctx, a)
}

// DockerAlerts holds the Docker alert settings. CPU is relative to the
// container capacity (explicit limit or host CPUs); Memory to the explicit
// limit only; Restarts counts restarts within RestartWindow; Unhealthy says
// whether a failing health check alerts, unless a container decides.
type DockerAlerts struct {
	CPU           dm.Threshold
	Memory        dm.Threshold
	Restarts      dm.Threshold
	RestartWindow time.Duration
	Unhealthy     bool
}

// DockerRecorder reconciles the inventory, stores metrics and lifecycle
// events and evaluates the Docker alerts in one short transaction.
type DockerRecorder struct {
	Statuses   port.DockerStatusRepository
	Containers port.ContainerRepository
	Alerts     port.AlertRepository
	Tx         port.TransactionRunner
	Evaluator  *dm.Evaluator
	Events     port.EventPublisher
	// Settings gives the thresholds and criteria, read at each collection.
	Settings port.Settings

	// Copied from Settings for one collection (see Record).
	thresholds DockerAlerts
	hysteresis float64
	// confirmFailures is the number of consecutive Docker failures that
	// raises the docker_collection alert.
	confirmFailures int
	// recreateWindow is how long a removed container may be linked to a
	// new instance with the same identity.
	recreateWindow time.Duration
}

// Record persists the attempt, evaluated with the settings in effect now.
func (r *DockerRecorder) Record(ctx context.Context, a DockerAttempt) error {
	v := r.Settings.Current().Values
	run := *r
	run.thresholds = DockerAlerts{
		CPU:           v.Docker.Alerts.CPU,
		Memory:        v.Docker.Alerts.Memory,
		Restarts:      v.Docker.Alerts.Restarts,
		RestartWindow: v.Docker.Alerts.RestartWindow,
		Unhealthy:     v.Docker.Alerts.Unhealthy,
	}
	run.hysteresis, run.confirmFailures = v.Alerts.Hysteresis, v.Docker.ConfirmFailures
	run.recreateWindow = max(10*v.Docker.CollectInterval, time.Hour)
	return run.record(ctx, a)
}

func (r *DockerRecorder) record(ctx context.Context, a DockerAttempt) error {
	var alertChanged bool
	err := r.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		ds, err := r.Statuses.Get(ctx, a.ServerID)
		if err != nil {
			return err
		}
		open, err := openAlerts(ctx, r.Alerts, a.ServerID, true)
		if err != nil {
			return err
		}
		at := a.StartedAt
		ds.LastCollectionAt, ds.DurationMS = &at, a.FinishedAt.Sub(a.StartedAt).Milliseconds()
		cat := port.CategoryOf(a.Err)

		var changes []dm.Change
		switch {
		case a.Err != nil && !cat.IsDocker():
			// The host itself was not reached: Docker's state is unknown.
			// Not a Docker failure, and no container alert is evaluated
			// (no redundant "stopped" alerts during a host outage).
			ds.State, ds.LastErrorCategory, ds.LastErrorMessage = entity.DockerHostUnavailable, cat, cat.Message()
		case a.Err != nil:
			ds.State, ds.LastErrorCategory, ds.LastErrorMessage = entity.DockerFailing, cat, cat.Message()
			ds.ConsecutiveFailures++
			changes = r.Evaluator.Evaluate(a.ServerID, open, []dm.Reading{r.collectionReading(ds)}, nil)
		default:
			ds.ConsecutiveFailures, ds.LastErrorCategory, ds.LastErrorMessage, ds.LastSuccessAt = 0, vo.ErrNone, "", &at
			readings, resolveAbsent, err := r.reconcile(ctx, a, ds, open)
			if err != nil {
				return err
			}
			readings = append(readings, r.collectionReading(ds))
			changes = r.Evaluator.Evaluate(a.ServerID, open, readings, resolveAbsent)
		}
		if alertChanged, err = persistAlertChanges(ctx, r.Alerts, a.ServerID, open, changes, at); err != nil {
			return err
		}
		return r.Statuses.Save(ctx, ds)
	})
	if err != nil {
		return fmt.Errorf("record docker collection of server %d: %w", a.ServerID, err)
	}
	r.Events.Publish(port.Event{
		Type:     port.EventDockerChanged,
		ServerID: a.ServerID,
		At:       a.FinishedAt,
	})
	if alertChanged {
		r.Events.Publish(port.Event{
			Type:     port.EventAlertChanged,
			ServerID: a.ServerID,
			At:       a.FinishedAt,
		})
	}
	return nil
}

func (r *DockerRecorder) collectionReading(ds *entity.DockerStatus) dm.Reading {
	target := vo.SeverityNone
	if ds.ConsecutiveFailures >= r.confirmFailures {
		target = vo.SeverityWarning
	}
	return dm.Reading{
		Kind:      vo.AlertDockerCollection,
		Value:     float64(ds.ConsecutiveFailures),
		Threshold: float64(r.confirmFailures),
		Target:    target,
		Immediate: true,
		Message:   fmt.Sprintf("Docker collection failing: %d consecutive failures (%s)", ds.ConsecutiveFailures, ds.LastErrorCategory),
	}
}

type pendingEvent struct {
	c *entity.Container
	e docker.Event
}

type measured struct {
	c *entity.Container
	m docker.Metrics
}

// reconcile applies a successful snapshot: updates the inventory
// (discovered, recreated, removed), stores metrics and events and returns
// the alert readings.
func (r *DockerRecorder) reconcile(ctx context.Context, a DockerAttempt, ds *entity.DockerStatus,
	open []entity.Alert) ([]dm.Reading, func(entity.Alert) bool, error) {
	now, snap := a.StartedAt, a.Snapshot
	ds.EngineVersion, ds.APIVersion = snap.Daemon.Version, snap.Daemon.APIVersion
	ds.HostCPUs, ds.HostMemoryBytes = &snap.Daemon.CPUs, &snap.Daemon.MemoryBytes

	known, err := r.Containers.ListForReconcile(ctx, a.ServerID, now.Add(-r.recreateWindow))
	if err != nil {
		return nil, nil, err
	}
	active := map[string]*entity.Container{}
	replaced := map[uint]bool{}
	for i := range known {
		if known[i].RemovedAt == nil {
			active[known[i].ContainerID] = &known[i]
		}
		if known[i].ReplacesID != nil {
			replaced[*known[i].ReplacesID] = true
		}
	}
	present := map[string]bool{}
	for _, dc := range snap.Containers {
		present[dc.ID] = true
	}

	var events []pendingEvent
	var save []*entity.Container
	// Removed since the last collection: kept in history.
	for i := range known {
		c := &known[i]
		if c.RemovedAt == nil && !present[c.ContainerID] {
			at := now
			c.RemovedAt = &at
			clearMetrics(c)
			events = append(events, pendingEvent{c, docker.PollEvent(docker.EventRemoved, c.LastSeenAt, now, c.State, "")})
			save = append(save, c)
		}
	}
	// Recreation candidates: the latest removed instance per identity
	// that no other instance replaced yet.
	candidates := map[string]*entity.Container{}
	for i := range known {
		c := &known[i]
		if c.RemovedAt != nil && !replaced[c.ID] {
			if prev, ok := candidates[c.IdentityKey]; !ok || c.ID > prev.ID {
				candidates[c.IdentityKey] = c
			}
		}
	}

	policies, err := r.Containers.Policies(ctx, a.ServerID)
	if err != nil {
		return nil, nil, err
	}
	ignored, expected := map[string]bool{}, map[string]bool{}
	// Whether a failing health check alerts, per container that decided.
	unhealthyAlerts := map[string]bool{}
	for _, p := range policies {
		ignored[p.IdentityKey], expected[p.IdentityKey] = p.IgnoreAlerts, p.ExpectRunning
		if p.UnhealthyAlerts != nil {
			unhealthyAlerts[p.IdentityKey] = *p.UnhealthyAlerts
		}
	}
	restarts, err := r.Containers.RestartsSince(ctx, a.ServerID, now.Add(-r.thresholds.RestartWindow))
	if err != nil {
		return nil, nil, err
	}

	var samples []measured
	running := map[string]bool{}
	unknown := map[string]bool{} // running but not measured: their metric alerts stay as they are
	ds.ContainersTotal, ds.ContainersRunning, ds.ContainersUnhealthy, ds.StatsMissing = len(snap.Containers), 0, 0, 0

	for _, dc := range snap.Containers {
		key := docker.IdentityKey(dc)
		c, existing := active[dc.ID]
		if existing {
			prev := docker.Container{
				State:        c.State,
				Health:       c.Health,
				StartedAt:    c.StartedAt,
				RestartCount: c.RestartCount,
			}
			for _, e := range docker.Transitions(prev, dc, c.LastSeenAt, now) {
				events = append(events, pendingEvent{c, e})
				if e.Kind == docker.EventRestarted {
					restarts[key] += e.Count
				}
			}
		} else {
			c = &entity.Container{
				ServerID:    a.ServerID,
				ContainerID: dc.ID,
				FirstSeenAt: now,
			}
			kind, from := docker.EventDiscovered, ""
			if old := candidates[key]; old != nil {
				c.ReplacesID, from = &old.ID, old.ContainerID
				delete(candidates, key)
				kind = docker.EventRecreated
			}
			events = append(events, pendingEvent{c, docker.Event{
				Kind:       kind,
				Source:     docker.SourcePoll,
				OccurredAt: now,
				NotBefore:  dc.CreatedAt,
				From:       from,
				To:         dc.State,
			}})
		}
		applyInspection(c, dc, key, now)
		save = append(save, c)

		if dc.State == docker.StateRunning {
			ds.ContainersRunning++
			running[key] = true
		}
		if dc.Health == docker.HealthUnhealthy {
			ds.ContainersUnhealthy++
		}
		st, ok := snap.Stats[dc.ID]
		switch {
		case dc.State != docker.StateRunning:
			clearMetrics(c) // a stopped container has no usage, not zero usage
		case !ok:
			ds.StatsMissing++
			unknown[key] = true
			clearMetrics(c)
		default:
			m := docker.ComputeMetrics(docker.Counters{
				ReadAt:     c.StatsReadAt,
				StartedAt:  c.StatsStartedAt,
				CPUTotalNS: c.CPUTotalNS,
				NetRx:      c.NetRxBytes,
				NetTx:      c.NetTxBytes,
				BlkRead:    c.BlkReadBytes,
				BlkWrite:   c.BlkWriteBytes,
			}, st, dc)
			applyMetrics(c, m, st, dc.StartedAt)
			samples = append(samples, measured{c, m})
		}
	}
	ds.State = entity.DockerOK
	if ds.StatsMissing > 0 {
		ds.State = entity.DockerPartial
	}
	if err := r.persist(ctx, a.ServerID, now, save, events, samples); err != nil {
		return nil, nil, err
	}

	// Alert readings, per identity key, skipping ignored ones.
	current := map[string]vo.Severity{}
	for _, al := range open {
		current[string(al.Kind)+"|"+al.Resource] = al.Severity
	}
	var readings []dm.Reading
	has := map[string]bool{}
	add := func(rd dm.Reading) {
		readings = append(readings, rd)
		has[string(rd.Kind)+"|"+rd.Resource] = true
	}
	for _, s := range samples {
		key := s.c.IdentityKey
		if ignored[key] {
			continue
		}
		if v := s.m.NormalizedCPU(); v != nil {
			add(r.percentReading(vo.AlertContainerCPU, key, *v, r.thresholds.CPU, current,
				fmt.Sprintf("CPU of %s at %.1f%% of its capacity (%.2g CPUs)", s.c.Name, *v, *s.m.CPUCapacity)))
		}
		if s.c.MemoryLimit != nil && s.m.MemPercent != nil {
			add(r.percentReading(vo.AlertContainerMemory, key, *s.m.MemPercent, r.thresholds.Memory, current,
				fmt.Sprintf("Memory of %s at %.1f%% of its limit", s.c.Name, *s.m.MemPercent)))
		}
	}
	for _, c := range save {
		key := c.IdentityKey
		if c.RemovedAt != nil || ignored[key] {
			continue
		}
		alertUnhealthy, decided := unhealthyAlerts[key]
		if !decided {
			alertUnhealthy = r.thresholds.Unhealthy
		}
		// Without the alert there is no reading: an open one resolves, as
		// for an ignored container.
		if alertUnhealthy && c.Health != docker.HealthNone && c.State == docker.StateRunning {
			target := vo.SeverityNone
			if c.Health == docker.HealthUnhealthy {
				target = vo.SeverityWarning
			}
			add(dm.Reading{
				Kind:     vo.AlertContainerUnhealthy,
				Resource: key,
				Target:   target,
				Message:  fmt.Sprintf("Health check of %s reports %s", c.Name, c.Health),
			})
		}
		n := float64(restarts[key])
		t := r.thresholds.Restarts
		add(dm.Reading{
			Kind:      vo.AlertContainerRestarts,
			Resource:  key,
			Value:     n,
			Target:    dm.Classify(n, t, 0, vo.SeverityNone),
			Threshold: t.Warning,
			Message:   fmt.Sprintf("%s restarted %d times in the last %s", c.Name, int(n), r.thresholds.RestartWindow),
		})
	}
	keys := make([]string, 0, len(expected))
	for k, want := range expected {
		if want && !ignored[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		target, msg := vo.SeverityNone, key+" is running"
		if !running[key] {
			target, msg = vo.SeverityCritical, key+" is expected to be running but is stopped or missing"
		}
		add(dm.Reading{
			Kind:      vo.AlertContainerStopped,
			Resource:  key,
			Value:     boolValue(running[key]),
			Threshold: 1,
			Target:    target,
			Message:   msg,
		})
	}
	resolveAbsent := func(al entity.Alert) bool {
		// Container removed, stopped, now ignored or no longer expected to
		// run: its condition is gone. Unmeasured containers keep theirs.
		return al.Kind != vo.AlertDockerCollection && !has[string(al.Kind)+"|"+al.Resource] && !unknown[al.Resource]
	}
	return readings, resolveAbsent, nil
}

// persist saves containers first (new ones get their IDs), then the
// events and samples that reference them.
func (r *DockerRecorder) persist(ctx context.Context, serverID uint, now time.Time, save []*entity.Container,
	events []pendingEvent, samples []measured) error {
	for _, c := range save {
		if err := r.Containers.Save(ctx, c); err != nil {
			return err
		}
	}
	rows := make([]entity.ContainerEvent, 0, len(events))
	for _, p := range events {
		rows = append(rows, entity.ContainerEvent{
			ContainerID:   p.c.ID,
			ServerID:      serverID,
			IdentityKey:   p.c.IdentityKey,
			ContainerName: p.c.Name,
			Kind:          p.e.Kind,
			Source:        p.e.Source,
			OccurredAt:    p.e.OccurredAt,
			NotBefore:     p.e.NotBefore,
			FromValue:     p.e.From,
			ToValue:       p.e.To,
			Count:         p.e.Count,
		})
	}
	if err := r.Containers.InsertEvents(ctx, rows); err != nil {
		return err
	}
	sampleRows := make([]entity.ContainerSample, 0, len(samples))
	for _, s := range samples {
		sampleRows = append(sampleRows, entity.ContainerSample{
			ContainerID:  s.c.ID,
			ServerID:     serverID,
			CollectedAt:  now,
			CPUPercent:   s.m.CPUPercent,
			MemUsedBytes: s.m.MemUsed,
			MemPercent:   s.m.MemPercent,
			NetRxRate:    s.m.NetRxRate,
			NetTxRate:    s.m.NetTxRate,
			BlkReadRate:  s.m.BlkReadRate,
			BlkWriteRate: s.m.BlkWriteRate,
			PIDs:         s.m.PIDs,
		})
	}
	return r.Containers.InsertSamples(ctx, sampleRows)
}

func (r *DockerRecorder) percentReading(kind vo.AlertKind, key string, v float64, t dm.Threshold,
	current map[string]vo.Severity, label string) dm.Reading {
	sev := dm.Classify(v, t, r.hysteresis, current[string(kind)+"|"+key])
	th := t.Warning
	if sev == vo.SeverityCritical {
		th = t.Critical
	}
	return dm.Reading{
		Kind:      kind,
		Resource:  key,
		Value:     v,
		Target:    sev,
		Threshold: th,
		Message:   fmt.Sprintf("%s (threshold %.0f%%)", label, th),
	}
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func applyInspection(c *entity.Container, dc docker.Container, key string, now time.Time) {
	repo, tag := docker.SplitImage(dc.Image)
	c.Name, c.IdentityKey, c.Image, c.ImageTag, c.ImageID = dc.Name, key, repo, tag, dc.ImageID
	c.ComposeProject, c.ComposeService = dc.ComposeProject, dc.ComposeService
	c.State, c.Health, c.DockerCreatedAt, c.StartedAt, c.FinishedAt = dc.State, dc.Health, dc.CreatedAt, dc.StartedAt, dc.FinishedAt
	c.ExitCode, c.RestartCount, c.RestartPolicy = dc.ExitCode, dc.RestartCount, dc.RestartPolicy
	// Never nil: the jsonb columns hold [] for "none".
	c.Ports, c.Networks, c.Mounts = append([]docker.Port{}, dc.Ports...), append([]docker.Network{}, dc.Networks...),
		append([]docker.Mount{}, dc.Mounts...)
	c.CPULimit, c.MemoryLimit = dc.CPULimit, dc.MemoryLimit
	c.LastSeenAt = now
}

func applyMetrics(c *entity.Container, m docker.Metrics, st docker.Stats, startedAt *time.Time) {
	at := st.ReadAt
	c.LastSampleAt = &at
	c.CPUPercent, c.CPUCapacity, c.MemUsedBytes, c.MemLimit, c.MemPercent = m.CPUPercent, m.CPUCapacity, m.MemUsed, m.MemLimit, m.MemPercent
	c.NetRxRate, c.NetTxRate, c.BlkReadRate, c.BlkWriteRate, c.PIDs = m.NetRxRate, m.NetTxRate, m.BlkReadRate, m.BlkWriteRate, m.PIDs
	c.StatsReadAt, c.StatsStartedAt = &at, startedAt
	c.CPUTotalNS, c.NetRxBytes, c.NetTxBytes, c.BlkReadBytes, c.BlkWriteBytes = st.CPUTotalNS, st.NetRx, st.NetTx, st.BlkRead, st.BlkWrite
}

// clearMetrics drops the latest metrics (never shown as zero) but keeps
// the raw counters: the next read decides whether they are still valid.
func clearMetrics(c *entity.Container) {
	c.CPUPercent, c.CPUCapacity, c.MemUsedBytes, c.MemLimit, c.MemPercent = nil, nil, nil, nil, nil
	c.NetRxRate, c.NetTxRate, c.BlkReadRate, c.BlkWriteRate, c.PIDs = nil, nil, nil, nil, nil
}
