package notification

import (
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

func TestMatches_FiltersTransitionsAndSeverity(t *testing.T) {
	base := entity.NotificationRule{
		Enabled:     true,
		MinSeverity: vo.SeverityWarning,
		OnOpen:      true,
		OnChange:    true,
		OnRecovery:  true,
	}
	opened := Trigger{
		Type:     EventAlertOpened,
		Kind:     vo.AlertCPU,
		Severity: vo.SeverityWarning,
		Peak:     vo.SeverityWarning,
		ServerID: 1,
		Tags:     []string{"prod", "web"},
	}
	container := Trigger{
		Type:     EventAlertOpened,
		Kind:     vo.AlertContainerStopped,
		Severity: vo.SeverityCritical,
		Peak:     vo.SeverityCritical,
		ServerID: 1,
		Container: ContainerRef{
			Project: "shop",
			Service: "api",
			Name:    "shop-api-1",
		},
	}
	cases := []struct {
		name string
		rule func(*entity.NotificationRule)
		t    Trigger
		want bool
	}{
		{"everything", nil, opened, true},
		{"disabled", func(r *entity.NotificationRule) { r.Enabled = false }, opened, false},
		{"opening not chosen", func(r *entity.NotificationRule) { r.OnOpen = false }, opened, false},
		{"other kind", func(r *entity.NotificationRule) { r.Kinds = entity.JSONList[vo.AlertKind]{vo.AlertDisk} }, opened, false},
		{"listed kind", func(r *entity.NotificationRule) { r.Kinds = entity.JSONList[vo.AlertKind]{vo.AlertCPU} }, opened, true},
		{"other server", func(r *entity.NotificationRule) { r.ServerIDs = entity.JSONList[uint]{2} }, opened, false},
		{"one tag in common", func(r *entity.NotificationRule) { r.Tags = entity.JSONList[string]{"db", "web"} }, opened, true},
		{"no tag in common", func(r *entity.NotificationRule) { r.Tags = entity.JSONList[string]{"db"} }, opened, false},
		{"docker filter skips host alerts", func(r *entity.NotificationRule) { r.ComposeProjects = entity.JSONList[string]{"shop"} }, opened, false},
		{"compose project and service", func(r *entity.NotificationRule) {
			r.ComposeProjects, r.Services = entity.JSONList[string]{"shop"}, entity.JSONList[string]{"api"}
		}, container, true},
		{"other container", func(r *entity.NotificationRule) { r.Containers = entity.JSONList[string]{"shop-web-1"} }, container, false},
		{"below the minimum", func(r *entity.NotificationRule) { r.MinSeverity = vo.SeverityCritical }, opened, false},
		{"reminder without repeat", nil, Trigger{
			Type:     EventAlertReminder,
			Kind:     vo.AlertCPU,
			Severity: vo.SeverityWarning,
		}, false},
		{"reminder", func(r *entity.NotificationRule) { r.RepeatSeconds = 3600 },
			Trigger{
				Type:     EventAlertReminder,
				Kind:     vo.AlertCPU,
				Severity: vo.SeverityWarning,
			}, true},
		// "Critical only, openings only" hears of an alert that opened as a
		// warning when it becomes critical...
		{"escalation into the range is the opening", func(r *entity.NotificationRule) {
			r.MinSeverity, r.OnChange = vo.SeverityCritical, false
		}, Trigger{
			Type:     EventAlertEscalated,
			Kind:     vo.AlertCPU,
			Severity: vo.SeverityCritical,
			Previous: vo.SeverityWarning,
		}, true},
		// ...but not of a change within its range.
		{"escalation within the range", func(r *entity.NotificationRule) { r.OnChange = false },
			Trigger{
				Type:     EventAlertEscalated,
				Kind:     vo.AlertCPU,
				Severity: vo.SeverityCritical,
				Previous: vo.SeverityWarning,
			}, false},
		// Good news reaches whoever got the bad news: improvements compare
		// the highest severity the alert reached.
		{"lowered from critical", func(r *entity.NotificationRule) { r.MinSeverity = vo.SeverityCritical },
			Trigger{
				Type:     EventAlertLowered,
				Kind:     vo.AlertCPU,
				Severity: vo.SeverityWarning,
				Peak:     vo.SeverityCritical,
			}, true},
		{"recovery of a critical alert", func(r *entity.NotificationRule) { r.MinSeverity = vo.SeverityCritical },
			Trigger{
				Type:     EventAlertResolved,
				Kind:     vo.AlertCPU,
				Severity: vo.SeverityWarning,
				Peak:     vo.SeverityCritical,
			}, true},
		{"recovery of a warning", func(r *entity.NotificationRule) { r.MinSeverity = vo.SeverityCritical },
			Trigger{
				Type:     EventAlertResolved,
				Kind:     vo.AlertCPU,
				Severity: vo.SeverityWarning,
				Peak:     vo.SeverityWarning,
			}, false},
		{"recovery not chosen", func(r *entity.NotificationRule) { r.OnRecovery = false },
			Trigger{
				Type:     EventAlertResolved,
				Kind:     vo.AlertCPU,
				Severity: vo.SeverityWarning,
				Peak:     vo.SeverityWarning,
			}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := base
			if c.rule != nil {
				c.rule(&r)
			}
			if got := Matches(r, c.t); got != c.want {
				t.Fatalf("Matches = %v, want %v", got, c.want)
			}
		})
	}
}

func TestOpens_OpeningOrEscalationIntoTheRange(t *testing.T) {
	warning := entity.NotificationRule{MinSeverity: vo.SeverityWarning}
	critical := entity.NotificationRule{MinSeverity: vo.SeverityCritical}
	cases := []struct {
		name string
		r    entity.NotificationRule
		t    Trigger
		want bool
	}{
		{"opening", warning, Trigger{Type: EventAlertOpened}, true},
		{"becomes critical for a critical-only rule", critical, Trigger{
			Type:     EventAlertEscalated,
			Previous: vo.SeverityWarning,
		}, true},
		{"escalation already in range", warning, Trigger{
			Type:     EventAlertEscalated,
			Previous: vo.SeverityWarning,
		}, false},
		{"lowering", critical, Trigger{
			Type:     EventAlertLowered,
			Previous: vo.SeverityCritical,
		}, false},
		{"reminder", warning, Trigger{Type: EventAlertReminder}, false},
	}
	for _, c := range cases {
		if got := Opens(c.r, c.t); got != c.want {
			t.Errorf("%s: Opens = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEventType_MonitoringStoppedIsNoRecovery(t *testing.T) {
	if typ, ok := EventType(entity.AlertEventResolved, entity.ResolutionRecovered); !ok || typ != EventAlertResolved {
		t.Fatalf("recovered: %q %v", typ, ok)
	}
	if _, ok := EventType(entity.AlertEventResolved, entity.ResolutionMonitoringStopped); ok {
		t.Fatal("an alert closed because its monitoring stopped is not a recovery")
	}
	if typ, ok := EventType(entity.AlertEventEscalated, ""); !ok || typ != EventAlertEscalated {
		t.Fatalf("escalated: %q %v", typ, ok)
	}
}

func TestContainerOf(t *testing.T) {
	if c := ContainerOf("compose:shop/api/2", "shop-api-2"); c != (ContainerRef{
		Project: "shop",
		Service: "api",
		Name:    "shop-api-2",
	}) {
		t.Fatalf("compose: %+v", c)
	}
	if c := ContainerOf("name:redis", ""); c != (ContainerRef{Name: "redis"}) {
		t.Fatalf("standalone: %+v", c)
	}
	if c := ContainerOf("", ""); c != (ContainerRef{}) {
		t.Fatalf("none: %+v", c)
	}
}

func TestPushPreferences_Wants(t *testing.T) {
	warning := Trigger{
		Type:     EventAlertOpened,
		Severity: vo.SeverityWarning,
		Peak:     vo.SeverityWarning,
	}
	recovery := Trigger{
		Type:     EventAlertResolved,
		Severity: vo.SeverityCritical,
		Peak:     vo.SeverityCritical,
	}
	if !DefaultPushPreferences.Wants(warning) || !DefaultPushPreferences.Wants(recovery) {
		t.Fatal("defaults: warnings and recoveries")
	}
	criticalOnly := PushPreferences{
		MinSeverity: vo.SeverityCritical,
		Recoveries:  true,
	}
	if criticalOnly.Wants(warning) || !criticalOnly.Wants(recovery) {
		t.Fatal("critical only")
	}
	if (PushPreferences{MinSeverity: vo.SeverityWarning}).Wants(recovery) {
		t.Fatal("recoveries off")
	}
}

func TestBackoff_StaysWithinFloorCapAndRetryAfter(t *testing.T) {
	for n := 1; n <= 40; n++ {
		ceiling := RetryCap
		if n < 16 {
			ceiling = min(RetryCap, RetryBase<<(n-1))
		}
		for range 50 {
			if d := Backoff(n, 0); d < RetryFloor || d >= RetryFloor+ceiling {
				t.Fatalf("attempt %d: %v outside [%v, %v)", n, d, RetryFloor, RetryFloor+ceiling)
			}
		}
	}
	if d := Backoff(1, 10*time.Minute); d != 10*time.Minute {
		t.Fatalf("Retry-After longer than the backoff wins: %v", d)
	}
	if d := Backoff(1, 48*time.Hour); d != RetryAfterCap {
		t.Fatalf("Retry-After is capped: %v", d)
	}
}
