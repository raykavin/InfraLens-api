package docker

import (
	"math"
	"testing"
	"time"
)

func i64(v int64) *int64 { return &v }

func TestIdentityKey(t *testing.T) {
	if k := IdentityKey(Container{
		Name:           "web",
		ComposeProject: "shop",
		ComposeService: "api",
	}); k != "compose:shop/api/1" {
		t.Fatal(k)
	}
	if k := IdentityKey(Container{
		Name:           "web",
		ComposeProject: "shop",
		ComposeService: "api",
		ComposeNumber:  "3",
	}); k != "compose:shop/api/3" {
		t.Fatal(k)
	}
	if k := IdentityKey(Container{Name: "redis"}); k != "name:redis" {
		t.Fatal(k)
	}
}

func TestSplitImage(t *testing.T) {
	for ref, want := range map[string][2]string{
		"nginx":                        {"nginx", "latest"},
		"nginx:1.27":                   {"nginx", "1.27"},
		"registry:5000/team/app:v2":    {"registry:5000/team/app", "v2"},
		"registry:5000/team/app":       {"registry:5000/team/app", "latest"},
		"alpine@sha256:abc":            {"alpine", ""},
		"sha256:0123456789abcdef":      {"sha256:0123456789abcdef", ""},
		"ghcr.io/org/img:1.0-alpine.3": {"ghcr.io/org/img", "1.0-alpine.3"},
	} {
		if r, tag := SplitImage(ref); r != want[0] || tag != want[1] {
			t.Errorf("%s: %s %s", ref, r, tag)
		}
	}
}

func TestMemoryUsed_ExcludesPageCache(t *testing.T) {
	if v := MemoryUsed(1000, map[string]uint64{"inactive_file": 300}); v != 700 { // cgroup v2
		t.Fatal(v)
	}
	if v := MemoryUsed(1000, map[string]uint64{"total_inactive_file": 200, "cache": 600}); v != 800 { // cgroup v1
		t.Fatal(v)
	}
	if v := MemoryUsed(1000, map[string]uint64{"cache": 600}); v != 400 { // old v1
		t.Fatal(v)
	}
	if v := MemoryUsed(100, map[string]uint64{"inactive_file": 300}); v != 0 {
		t.Fatal(v)
	}
}

func TestComputeMetrics_RatesFromElapsedTime(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	started := t0.Add(-time.Hour)
	c := Container{StartedAt: &started}
	prev := Counters{
		ReadAt:     &t0,
		StartedAt:  &started,
		CPUTotalNS: i64(1e9),
		NetRx:      i64(1000),
		NetTx:      i64(0),
		BlkRead:    i64(0),
		BlkWrite:   i64(500),
	}
	// 20s between daemon reads (not the configured interval).
	cur := Stats{
		ReadAt:     t0.Add(20 * time.Second),
		CPUTotalNS: i64(1e9 + 50e9),
		OnlineCPUs: 4,
		MemUsed:    i64(512 << 20),
		MemLimit:   i64(8 << 30),
		NetRx:      i64(21000),
		NetTx:      i64(0),
		BlkRead:    i64(4000),
		BlkWrite:   i64(100),
		PIDs:       i64(12),
	}
	m := ComputeMetrics(prev, cur, c)
	if m.CPUPercent == nil || math.Abs(*m.CPUPercent-250) > 1e-9 {
		t.Fatalf("cpu %v (2.5 CPUs = 250%%, may exceed 100)", m.CPUPercent)
	}
	if n := m.NormalizedCPU(); n == nil || math.Abs(*n-62.5) > 1e-9 || *m.CPUCapacity != 4 {
		t.Fatalf("normalized %v capacity %v", n, m.CPUCapacity)
	}
	if *m.NetRxRate != 1000 || *m.NetTxRate != 0 || *m.BlkReadRate != 200 {
		t.Fatalf("rates %v %v %v", *m.NetRxRate, *m.NetTxRate, *m.BlkReadRate)
	}
	if m.BlkWriteRate != nil {
		t.Fatal("a counter that went backwards must give no rate, not a negative or zero one")
	}
	if *m.MemLimit != 8<<30 || math.Abs(*m.MemPercent-6.25) > 1e-9 || *m.PIDs != 12 {
		t.Fatalf("mem %v %v", *m.MemLimit, *m.MemPercent)
	}
}

func TestComputeMetrics_NoRateWithoutValidBaseline(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	oldStart, newStart := t0.Add(-time.Hour), t0.Add(5*time.Second)
	cur := Stats{
		ReadAt:     t0.Add(10 * time.Second),
		CPUTotalNS: i64(5e9),
		NetRx:      i64(10),
	}

	if m := ComputeMetrics(Counters{}, cur, Container{StartedAt: &newStart}); m.CPUPercent != nil || m.NetRxRate != nil {
		t.Fatal("first read has no rate")
	}
	restarted := Counters{
		ReadAt:     &t0,
		StartedAt:  &oldStart,
		CPUTotalNS: i64(1e9),
		NetRx:      i64(1),
	}
	if m := ComputeMetrics(restarted, cur, Container{StartedAt: &newStart}); m.CPUPercent != nil || m.NetRxRate != nil {
		t.Fatal("restart resets counters: no rate")
	}
	same := Counters{
		ReadAt:     &cur.ReadAt,
		StartedAt:  &newStart,
		CPUTotalNS: i64(1e9),
	}
	if m := ComputeMetrics(same, cur, Container{StartedAt: &newStart}); m.CPUPercent != nil {
		t.Fatal("no elapsed time: no rate")
	}
}

func TestComputeMetrics_ExplicitLimitsWinAndUnlimitedIsIgnored(t *testing.T) {
	limit, cpus := int64(256<<20), 0.5
	cur := Stats{
		ReadAt:     time.Now(),
		MemUsed:    i64(128 << 20),
		MemLimit:   i64(math.MaxInt64 &^ 4095),
		OnlineCPUs: 8,
	}
	m := ComputeMetrics(Counters{}, cur, Container{
		MemoryLimit: &limit,
		CPULimit:    &cpus,
	})
	if *m.MemLimit != limit || *m.MemPercent != 50 || *m.CPUCapacity != 0.5 {
		t.Fatalf("%v %v %v", *m.MemLimit, *m.MemPercent, *m.CPUCapacity)
	}
	m = ComputeMetrics(Counters{}, cur, Container{})
	if m.MemLimit != nil || m.MemPercent != nil {
		t.Fatal("an unlimited cgroup must not produce a percentage")
	}
}

func TestTransitions(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t0.Add(time.Minute)
	inWindow := t0.Add(20 * time.Second)
	earlier := t0.Add(-time.Hour)
	code := 137

	cases := []struct {
		name       string
		prev, cur  Container
		kinds      []string
		wantSource string
	}{
		{"started", Container{
			State:     StateExited,
			StartedAt: &earlier,
		}, Container{
			State:     StateRunning,
			StartedAt: &inWindow,
		},
			[]string{EventStarted}, SourceDocker},
		{"stopped", Container{
			State:     StateRunning,
			StartedAt: &earlier,
		},
			Container{
				State:      StateExited,
				StartedAt:  &earlier,
				FinishedAt: &inWindow,
				ExitCode:   &code,
			},
			[]string{EventStopped}, SourceDocker},
		{"restarted by policy", Container{
			State:        StateRunning,
			StartedAt:    &earlier,
			RestartCount: 1,
		},
			Container{
				State:        StateRunning,
				StartedAt:    &inWindow,
				RestartCount: 3,
			}, []string{EventRestarted}, SourceDocker},
		{"paused", Container{State: StateRunning}, Container{State: StatePaused}, []string{EventStateChanged}, SourcePoll},
		{"health", Container{
			State:  StateRunning,
			Health: HealthHealthy,
		}, Container{
			State:  StateRunning,
			Health: HealthUnhealthy,
		},
			[]string{EventHealthChanged}, SourcePoll},
		{"stopped with implausible time", Container{State: StateRunning},
			Container{
				State:      StateExited,
				FinishedAt: &earlier,
			}, []string{EventStopped}, SourcePoll},
		{"unchanged", Container{
			State:     StateRunning,
			StartedAt: &earlier,
		}, Container{
			State:     StateRunning,
			StartedAt: &earlier,
		}, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := Transitions(tc.prev, tc.cur, t0, now)
			if len(ev) != len(tc.kinds) {
				t.Fatalf("%+v", ev)
			}
			for i, k := range tc.kinds {
				if ev[i].Kind != k || ev[i].Source != tc.wantSource {
					t.Fatalf("%+v", ev[i])
				}
				if ev[i].Source == SourcePoll && (ev[i].NotBefore == nil || !ev[i].NotBefore.Equal(t0) || !ev[i].OccurredAt.Equal(now)) {
					t.Fatalf("poll events carry their window: %+v", ev[i])
				}
			}
		})
	}
	ev := Transitions(Container{
		State:        StateRunning,
		RestartCount: 1,
	}, Container{
		State:        StateRunning,
		StartedAt:    &inWindow,
		RestartCount: 3,
	}, t0, now)
	if ev[0].Count != 2 {
		t.Fatalf("restart count delta %d", ev[0].Count)
	}
	ev = Transitions(Container{State: StateRunning}, Container{
		State:      StateExited,
		FinishedAt: &inWindow,
		ExitCode:   &code,
	}, t0, now)
	if ev[0].Count != 137 || !ev[0].OccurredAt.Equal(inWindow) {
		t.Fatalf("%+v", ev[0])
	}
}
