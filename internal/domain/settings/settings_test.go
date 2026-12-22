package settings

import (
	"errors"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// defaults mirrors configs/api.example.yml.
func defaults() Values {
	t := func(w, c float64) dm.Threshold {
		return dm.Threshold{
			Warning:  w,
			Critical: c,
		}
	}
	return Values{
		Monitoring: Monitoring{
			CollectInterval:   time.Minute,
			ConnectTimeout:    10 * time.Second,
			CommandTimeout:    20 * time.Second,
			MaxConcurrent:     10,
			ConfirmFailures:   3,
			RecoverySuccesses: 2,
			KeepaliveInterval: 15 * time.Second,
			ConnectionMaxAge:  time.Hour,
		},
		Alerts: Alerts{
			CPU:                t(85, 95),
			Memory:             t(85, 95),
			Swap:               t(50, 80),
			Disk:               t(80, 90),
			Inodes:             t(80, 90),
			Hysteresis:         5,
			MinConsecutive:     2,
			PartialCollections: 3,
		},
		Docker: Docker{
			CollectInterval: time.Minute,
			CommandTimeout:  30 * time.Second,
			MaxConcurrent:   5,
			ConfirmFailures: 3,
			Alerts: DockerAlerts{
				CPU:           t(85, 95),
				Memory:        t(85, 95),
				Restarts:      t(3, 10),
				RestartWindow: time.Hour,
				Unhealthy:     true,
			},
		},
		Retention: Retention{
			Metrics:         720 * time.Hour,
			Events:          4320 * time.Hour,
			Deliveries:      720 * time.Hour,
			CleanupInterval: time.Hour,
		},
		Notifications: Notifications{
			WebhookMaxTimeout: 10 * time.Second,
			MaxAttempts:       5,
		},
	}
}

func fields(err error) map[string]string {
	var v *errs.ValidationError
	if !errors.As(err, &v) {
		return nil
	}
	out := map[string]string{}
	for _, f := range v.Fields {
		out[f.Field] = f.Message
	}
	return out
}

func TestDefaultsAreValidAndEveryFieldRoundTrips(t *testing.T) {
	d := defaults()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if flat := d.Flatten(); len(flat) != len(Fields) {
		t.Fatalf("%d fields flattened, %d declared", len(flat), len(Fields))
	}
	// Overriding a key must change exactly that key.
	for _, f := range Fields {
		x := f.Get(d) + 1
		if f.Unit == Flag {
			x = 1 - f.Get(d)
		}
		v, err := d.Apply(Overrides{f.Key: x}, false)
		if err != nil {
			t.Fatalf("%s: %v", f.Key, err)
		}
		if diff := Diff(d, v); len(diff) != 1 || diff[0] != f.Key {
			t.Fatalf("override of %s changed %v", f.Key, diff)
		}
	}
}

func TestApply_OverridesWinOverDefaultsAndRejectBadInput(t *testing.T) {
	v, err := defaults().Apply(Overrides{"monitoring.collect_interval": 120, "alerts.cpu.warning": 70}, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Monitoring.CollectInterval != 2*time.Minute || v.Alerts.CPU.Warning != 70 || v.Alerts.CPU.Critical != 95 {
		t.Fatalf("got %+v %+v", v.Monitoring, v.Alerts.CPU)
	}
	_, err = defaults().Apply(Overrides{"auth.cookie_secure": 1, "monitoring.max_concurrent": 2.5, "retention.metrics": -1}, false)
	got := fields(err)
	if got["auth.cookie_secure"] == "" || got["monitoring.max_concurrent"] != "must be a whole number" || got["retention.metrics"] != "is invalid" {
		t.Fatalf("got %v", got)
	}
}

func TestApply_FlagsAreOnOrOff(t *testing.T) {
	v, err := defaults().Apply(Overrides{"docker.alerts.unhealthy": 0}, false)
	if err != nil || v.Docker.Alerts.Unhealthy {
		t.Fatalf("turning the unhealthy alert off: %v %+v", err, v.Docker.Alerts)
	}
	if got := v.Flatten()["docker.alerts.unhealthy"]; got != 0 {
		t.Fatalf("flattened %v", got)
	}
	for _, bad := range []float64{0.5, 2} {
		_, err := defaults().Apply(Overrides{"docker.alerts.unhealthy": bad}, false)
		if fields(err)["docker.alerts.unhealthy"] != "must be 0 (off) or 1 (on)" {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := defaults().Apply(Overrides{"docker.alerts.unhealthy": 0}, true); fields(err)["docker.alerts.unhealthy"] == "" {
		t.Error("the unhealthy alert is global, not a server exception")
	}
}

func TestValidate_PreventsOverlappingCollectionsAndInvertedThresholds(t *testing.T) {
	v, err := defaults().Apply(Overrides{"monitoring.collect_interval": 30, "alerts.disk.warning": 95,
		"docker.command_timeout": 60, "retention.cleanup_interval": 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	got := fields(v.Validate())
	for _, key := range []string{"monitoring.collect_interval", "alerts.disk.warning", "docker.collect_interval", "retention.cleanup_interval"} {
		if got[key] == "" {
			t.Errorf("%s accepted (errors: %v)", key, got)
		}
	}
}

func TestValidate_CollectionIntervalFitsTheConnectionMode(t *testing.T) {
	cases := []struct {
		name string
		o    Overrides
		ok   bool
	}{
		{"new connection: connect and command fit", Overrides{"monitoring.collect_interval": 5, "monitoring.connect_timeout": 2,
			"monitoring.command_timeout": 2}, true},
		{"new connection: connect and command take the interval", Overrides{"monitoring.collect_interval": 5,
			"monitoring.connect_timeout": 2, "monitoring.command_timeout": 3}, false},
		{"persistent: only the command counts", Overrides{"monitoring.persistent_connections": 1,
			"monitoring.collect_interval": 5, "monitoring.connect_timeout": 10, "monitoring.command_timeout": 4}, true},
		{"persistent: the command takes the interval", Overrides{"monitoring.persistent_connections": 1,
			"monitoring.collect_interval": 5, "monitoring.command_timeout": 5}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := defaults().Apply(tc.o, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := fields(v.Validate())["monitoring.collect_interval"]; (got == "") != tc.ok {
				t.Fatalf("collect_interval error %q, want ok=%v", got, tc.ok)
			}
		})
	}
}

func TestValidate_RejectsValuesOutOfBounds(t *testing.T) {
	cases := []struct {
		key string
		o   Overrides
		msg string
	}{
		{"monitoring.collect_interval", Overrides{"monitoring.collect_interval": 86401}, "must be between 5 and 86400"},
		{"monitoring.collect_interval", Overrides{"monitoring.collect_interval": 4}, "must be between 5 and 86400"},
		{"monitoring.keepalive_interval", Overrides{"monitoring.keepalive_interval": 4}, "must be between 5 and 600"},
		{"monitoring.connection_max_age", Overrides{"monitoring.connection_max_age": 59}, "must be between 60 and 86400"},
		{"monitoring.command_timeout", Overrides{"monitoring.command_timeout": 601}, "must be between 1 and 600"},
		{"monitoring.max_concurrent", Overrides{"monitoring.max_concurrent": 1001}, "must be between 1 and 1000"},
		{"monitoring.confirm_failures", Overrides{"monitoring.confirm_failures": 101}, "must be between 1 and 100"},
		{"retention.metrics", Overrides{"retention.metrics": 3651 * 86400}, "must be between 3600 and 315360000"},
		{"docker.alerts.restarts.critical", Overrides{"docker.alerts.restarts.critical": 1001}, "must be at most 1000"},
		{"alerts.swap.warning", Overrides{"alerts.hysteresis": 40, "alerts.swap.warning": 40}, "must be greater than the hysteresis (40)"},
	}
	for _, tc := range cases {
		v, err := defaults().Apply(tc.o, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := fields(v.Validate())[tc.key]; got != tc.msg {
			t.Errorf("%s: got %q, want %q", tc.key, got, tc.msg)
		}
	}
}

func TestServerExceptions(t *testing.T) {
	if err := ValidateServer(Overrides{"alerts.memory.warning": 92, "alerts.memory.critical": 98}, 5); err != nil {
		t.Fatal(err)
	}
	got := fields(ValidateServer(Overrides{
		"alerts.cpu.warning":          90, // without its critical level
		"monitoring.collect_interval": 30, // not a per-server setting
	}, 5))
	if got["alerts.cpu.warning"] == "" && got["monitoring.collect_interval"] == "" {
		t.Fatalf("got %v", got)
	}
	got = fields(ValidateServer(Overrides{"alerts.cpu.warning": 90}, 5))
	if got["alerts.cpu.warning"] != "must be set together with the other level" {
		t.Fatalf("got %v", got)
	}
	got = fields(ValidateServer(Overrides{"alerts.disk.warning": 95, "alerts.disk.critical": 90}, 5))
	if got["alerts.disk.warning"] != "must be below the critical level" {
		t.Fatalf("got %v", got)
	}
	// An alert must be able to clear: warning - hysteresis has to stay above 0.
	got = fields(ValidateServer(Overrides{"alerts.disk.warning": 5, "alerts.disk.critical": 90}, 5))
	if got["alerts.disk.warning"] != "must be greater than the hysteresis (5)" {
		t.Fatalf("got %v", got)
	}

	g := defaults()
	s := NewSnapshot(g, map[uint]Overrides{7: {"alerts.memory.warning": 92, "alerts.memory.critical": 98}})
	if m := s.For(7).Alerts.Thresholds()[vo.AlertMemory]; m.Warning != 92 || m.Critical != 98 {
		t.Fatalf("server 7 memory %+v", m)
	}
	if s.For(7).Alerts.CPU != g.Alerts.CPU || s.For(8).Alerts.Memory != g.Alerts.Memory {
		t.Fatal("an exception leaked into other thresholds or servers")
	}
}
