package monitoring

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	"github.com/raykavin/infra-lens/internal/domain/docker"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// Docker recorder scenarios against PostgreSQL with fixture snapshots;
// no Docker daemon or server is involved.

func (e *recorderEnv) dockerRecorder() *DockerRecorder {
	return &DockerRecorder{
		Statuses:   postgres.DockerStatusRepository{DB: e.db},
		Containers: postgres.ContainerRepository{DB: e.db},
		Alerts:     postgres.AlertRepository{DB: e.db},
		Tx:         e.db,
		Evaluator:  dm.NewEvaluator(2),
		Events:     nopPublisher{},
		Settings:   testSettings, // recreate window: 1h
	}
}

func (e *recorderEnv) dockerRecord(t *testing.T, r *DockerRecorder, min int, s docker.Snapshot, err error) {
	t.Helper()
	if rerr := r.Record(context.Background(), DockerAttempt{
		ServerID:   e.serverID,
		StartedAt:  at(min),
		FinishedAt: at(min).Add(2 * time.Second),
		Snapshot:   s,
		Err:        err,
	}); rerr != nil {
		t.Fatal(rerr)
	}
}

func (e *recorderEnv) containers(t *testing.T, removed bool) map[string]port.ContainerListItem {
	t.Helper()
	res, err := (postgres.ContainerRepository{DB: e.db}).Search(context.Background(),
		port.ContainerFilter{IncludeRemoved: removed}, pagination.Page{
			Number:  1,
			PerPage: 100,
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]port.ContainerListItem{}
	for _, it := range res.Data {
		out[it.Container.ContainerID] = it
	}
	return out
}

func (e *recorderEnv) events(t *testing.T, id uint) []string {
	t.Helper()
	ev, err := (postgres.ContainerRepository{DB: e.db}).Events(context.Background(), id, 100)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for i := len(ev) - 1; i >= 0; i-- {
		kinds = append(kinds, ev[i].Kind+"/"+ev[i].Source)
	}
	return kinds
}

func (e *recorderEnv) dockerStatus(t *testing.T) *entity.DockerStatus {
	t.Helper()
	st, err := (postgres.DockerStatusRepository{DB: e.db}).Get(context.Background(), e.serverID)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func ptrI64(v int64) *int64 { return &v }

var (
	webStarted = t0.Add(-time.Hour)
	memLimit   = int64(1000)
)

func web(id string, restarts int, started time.Time, health string) docker.Container {
	return docker.Container{
		ID:             id,
		Name:           "shop-web-1",
		Image:          "shop/web:2.1",
		State:          docker.StateRunning,
		Health:         health,
		ComposeProject: "shop",
		ComposeService: "web",
		ComposeNumber:  "1",
		StartedAt:      &started,
		RestartCount:   restarts,
		MemoryLimit:    &memLimit,
	}
}

func job(state string) docker.Container {
	return docker.Container{
		ID:     "job",
		Name:   "backup",
		Image:  "alpine",
		State:  state,
		Health: docker.HealthNone,
	}
}

// webStats reads cpuNS of CPU time and mem bytes at minute min.
func webStats(min int, cpuNS, mem int64) docker.Stats {
	return docker.Stats{
		ReadAt:     at(min),
		CPUTotalNS: ptrI64(cpuNS),
		OnlineCPUs: 2,
		MemUsed:    ptrI64(mem),
		MemLimit:   ptrI64(memLimit),
		NetRx:      ptrI64(cpuNS / 1000),
		NetTx:      ptrI64(0),
		PIDs:       ptrI64(5),
	}
}

func snap(cs []docker.Container, stats map[string]docker.Stats) docker.Snapshot {
	return docker.Snapshot{
		Daemon: docker.Daemon{
			Version:     "27.3.1",
			APIVersion:  "1.45",
			CPUs:        2,
			MemoryBytes: 8 << 30,
		},
		Containers: cs,
		Stats:      stats,
	}
}

func TestDockerRecorder_InventoryMetricsAndLifecycle(t *testing.T) {
	e := newRecorderEnv(t)
	r := e.dockerRecorder()

	// Discovery: no baseline yet, so no CPU or rates; a stopped container
	// has no metrics at all (not zeros).
	e.dockerRecord(t, r, 0, snap([]docker.Container{web("w1", 0, webStarted, docker.HealthHealthy), job(docker.StateExited)},
		map[string]docker.Stats{"w1": webStats(0, 10e9, 400)}), nil)
	cs := e.containers(t, false)
	w, j := cs["w1"].Container, cs["job"].Container
	if w.IdentityKey != "compose:shop/web/1" || w.Image != "shop/web" || w.ImageTag != "2.1" || w.CPUPercent != nil ||
		*w.MemUsedBytes != 400 || *w.MemPercent != 40 || w.NetRxRate != nil {
		t.Fatalf("web after discovery %+v", w)
	}
	if j.CPUPercent != nil || j.MemUsedBytes != nil || j.PIDs != nil {
		t.Fatal("stopped container must have no metrics")
	}
	if ev := e.events(t, w.ID); len(ev) != 1 || ev[0] != "discovered/poll" {
		t.Fatalf("events %v", ev)
	}
	st := e.dockerStatus(t)
	if st.State != entity.DockerOK || st.ContainersTotal != 2 || st.ContainersRunning != 1 || st.EngineVersion != "27.3.1" {
		t.Fatalf("status %+v", st)
	}

	// One minute later: CPU from the counter delta over the elapsed time.
	e.dockerRecord(t, r, 1, snap([]docker.Container{web("w1", 0, webStarted, docker.HealthHealthy), job(docker.StateExited)},
		map[string]docker.Stats{"w1": webStats(1, 10e9+60e9, 500)}), nil)
	w = e.containers(t, false)["w1"].Container
	if w.CPUPercent == nil || *w.CPUPercent != 100 || *w.CPUCapacity != 2 || *w.NetRxRate != 1e6 {
		t.Fatalf("cpu %v capacity %v rx %v", w.CPUPercent, w.CPUCapacity, w.NetRxRate)
	}

	// Restart (policy): counters reset, no rate this time, restart event.
	restarted := at(2).Add(-10 * time.Second)
	e.dockerRecord(t, r, 2, snap([]docker.Container{web("w1", 1, restarted, docker.HealthHealthy), job(docker.StateExited)},
		map[string]docker.Stats{"w1": webStats(2, 1e9, 100)}), nil)
	w = e.containers(t, false)["w1"].Container
	if w.CPUPercent != nil || w.RestartCount != 1 {
		t.Fatalf("after restart cpu=%v restarts=%d", w.CPUPercent, w.RestartCount)
	}
	if ev := e.events(t, w.ID); len(ev) != 2 || ev[1] != "restarted/docker" {
		t.Fatalf("events %v", ev)
	}

	// Compose recreation: the old instance is kept as removed, the new one
	// is linked to it.
	e.dockerRecord(t, r, 3, snap([]docker.Container{web("w2", 0, at(3).Add(-5*time.Second), docker.HealthHealthy),
		job(docker.StateExited)}, map[string]docker.Stats{"w2": webStats(3, 1e9, 100)}), nil)
	all := e.containers(t, true)
	old, cur := all["w1"].Container, all["w2"].Container
	if old.RemovedAt == nil || cur.ReplacesID == nil || *cur.ReplacesID != old.ID || cur.IdentityKey != old.IdentityKey {
		t.Fatalf("recreation old=%+v new=%+v", old, cur)
	}
	if ev := e.events(t, old.ID); ev[len(ev)-1] != "removed/poll" {
		t.Fatalf("old events %v", ev)
	}
	if ev := e.events(t, cur.ID); len(ev) != 1 || ev[0] != "recreated/poll" {
		t.Fatalf("new events %v", ev)
	}
	if _, listed := e.containers(t, false)["w1"]; listed {
		t.Fatal("removed containers are hidden unless asked for")
	}

	// History buckets come from the samples of that instance only.
	h, err := (postgres.ContainerRepository{DB: e.db}).History(context.Background(), old.ID, at(0), at(5), time.Minute)
	if err != nil || len(h) != 3 || h[0].CPUAvg != nil || *h[1].CPUAvg != 100 {
		t.Fatalf("history %v %+v", err, h)
	}
}

func TestDockerRecorder_AlertsPoliciesAndHostOutage(t *testing.T) {
	e := newRecorderEnv(t)
	r := e.dockerRecorder()
	repo := postgres.ContainerRepository{DB: e.db}
	ctx := context.Background()
	dockerAlerts := func() map[vo.AlertKind]entity.Alert {
		out := map[vo.AlertKind]entity.Alert{}
		for k, a := range e.openAlerts(t) {
			if k.IsDocker() {
				out[k] = a
			}
		}
		return out
	}
	both := func(min int, jobState, health string, mem int64) {
		e.dockerRecord(t, r, min, snap([]docker.Container{web("w1", 0, webStarted, health), job(jobState)},
			map[string]docker.Stats{"w1": webStats(min, int64(min+1)*10e9, mem)}), nil)
	}

	both(0, docker.StateRunning, docker.HealthHealthy, 100)
	if err := repo.SavePolicy(ctx, &entity.ContainerPolicy{
		ServerID:      e.serverID,
		IdentityKey:   "name:backup",
		ExpectRunning: true,
	}); err != nil {
		t.Fatal(err)
	}
	// The job stops and web turns unhealthy near its memory limit: alerts
	// open only after the minimum consecutive samples.
	both(1, docker.StateExited, docker.HealthUnhealthy, 960)
	if len(dockerAlerts()) != 0 {
		t.Fatal("alerts opened on the first sample")
	}
	both(2, docker.StateExited, docker.HealthUnhealthy, 960)
	a := dockerAlerts()
	if a[vo.AlertContainerStopped].Severity != vo.SeverityCritical || a[vo.AlertContainerStopped].Resource != "name:backup" ||
		a[vo.AlertContainerUnhealthy].Resource != "compose:shop/web/1" || a[vo.AlertContainerMemory].Severity != vo.SeverityCritical {
		t.Fatalf("alerts %+v", a)
	}

	// Host unreachable: Docker state unknown, no Docker failure counted and
	// no alert change (no redundant "stopped" alerts).
	for m := 3; m < 8; m++ {
		e.dockerRecord(t, r, m, docker.Snapshot{}, &port.SSHError{
			Category: vo.ErrTimeout,
			Err:      errors.New("timeout"),
		})
	}
	if st := e.dockerStatus(t); st.State != entity.DockerHostUnavailable || st.ConsecutiveFailures != 0 {
		t.Fatalf("status %+v", st)
	}
	if len(dockerAlerts()) != 3 {
		t.Fatalf("alerts changed during the host outage: %+v", dockerAlerts())
	}

	// Docker itself failing (host reachable): a warning after 3 failures,
	// resolved by the next success.
	for m := 8; m < 11; m++ {
		e.dockerRecord(t, r, m, docker.Snapshot{}, &port.SSHError{
			Category: vo.ErrDockerPermission,
			Err:      errors.New("denied"),
		})
	}
	if st := e.dockerStatus(t); st.State != entity.DockerFailing || st.ConsecutiveFailures != 3 ||
		dockerAlerts()[vo.AlertDockerCollection].Severity != vo.SeverityWarning {
		t.Fatalf("status %+v alerts %+v", st, dockerAlerts())
	}

	// Ignoring web resolves its alerts; the job running again resolves the
	// stopped alert; Docker working again resolves the collection alert.
	if err := repo.SavePolicy(ctx, &entity.ContainerPolicy{
		ServerID:     e.serverID,
		IdentityKey:  "compose:shop/web/1",
		IgnoreAlerts: true,
	}); err != nil {
		t.Fatal(err)
	}
	both(11, docker.StateRunning, docker.HealthUnhealthy, 960)
	both(12, docker.StateRunning, docker.HealthUnhealthy, 960)
	if left := dockerAlerts(); len(left) != 0 {
		t.Fatalf("alerts left open %+v", left)
	}
	if e.dockerStatus(t).ConsecutiveFailures != 0 {
		t.Fatal("failure streak not reset")
	}
}

// A failing health check alerts by the global setting unless the container
// decided otherwise, either way; turning the alert off resolves an open one.
func TestDockerRecorder_UnhealthyAlertsFollowTheSettingUnlessTheContainerDecides(t *testing.T) {
	e := newRecorderEnv(t)
	r := e.dockerRecorder()
	repo := postgres.ContainerRepository{DB: e.db}
	ctx := context.Background()
	off := testSettings
	off.Docker.Alerts.Unhealthy = false
	unhealthy := func() bool {
		_, ok := e.openAlerts(t)[vo.AlertContainerUnhealthy]
		return ok
	}
	twice := func(from int) {
		for m := from; m < from+2; m++ {
			e.dockerRecord(t, r, m, snap([]docker.Container{web("w1", 0, webStarted, docker.HealthUnhealthy)},
				map[string]docker.Stats{"w1": webStats(m, int64(m+1)*10e9, 100)}), nil)
		}
	}
	decide := func(v *bool) {
		if err := repo.SavePolicy(ctx, &entity.ContainerPolicy{
			ServerID:        e.serverID,
			IdentityKey:     "compose:shop/web/1",
			UnhealthyAlerts: v,
		}); err != nil {
			t.Fatal(err)
		}
	}
	yes, no := true, false

	twice(0)
	if !unhealthy() {
		t.Fatal("the global setting on: the alert opens")
	}
	r.Settings = off
	twice(2)
	if unhealthy() {
		t.Fatal("the global setting off: the open alert resolves")
	}
	decide(&yes)
	twice(4)
	if !unhealthy() {
		t.Fatal("the container alerts although the global setting is off")
	}
	if c := e.containers(t, false)["w1"]; c.UnhealthyAlerts == nil || !*c.UnhealthyAlerts {
		t.Fatalf("the container's choice is listed: %+v", c.UnhealthyAlerts)
	}
	r.Settings = testSettings
	decide(&no)
	twice(6)
	if unhealthy() {
		t.Fatal("the container does not alert although the global setting is on")
	}
	decide(nil)
	twice(8)
	if !unhealthy() {
		t.Fatal("no choice: the global setting again")
	}
}
