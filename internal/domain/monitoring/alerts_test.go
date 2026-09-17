package monitoring

import (
	"testing"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

var th = Threshold{
	Warning:  80,
	Critical: 90,
}

func TestClassify_Hysteresis(t *testing.T) {
	tests := []struct {
		value   float64
		current vo.Severity
		want    vo.Severity
	}{
		{79, vo.SeverityNone, vo.SeverityNone},
		{80, vo.SeverityNone, vo.SeverityWarning},
		{91, vo.SeverityNone, vo.SeverityCritical},
		{87, vo.SeverityCritical, vo.SeverityCritical}, // within hysteresis of critical
		{84, vo.SeverityCritical, vo.SeverityWarning},
		{77, vo.SeverityWarning, vo.SeverityWarning}, // within hysteresis of warning
		{74, vo.SeverityWarning, vo.SeverityNone},
	}
	for _, tt := range tests {
		if got := Classify(tt.value, th, 5, tt.current); got != tt.want {
			t.Errorf("Classify(%v, %s) = %s, want %s", tt.value, tt.current, got, tt.want)
		}
	}
}

func reading(v float64, cur vo.Severity) Reading {
	return Reading{
		Kind:      vo.AlertCPU,
		Value:     v,
		Target:    Classify(v, th, 5, cur),
		Threshold: th.Warning,
	}
}

func TestEvaluator_RequiresConsecutiveSamples(t *testing.T) {
	e := NewEvaluator(2)
	if ch := e.Evaluate(1, nil, []Reading{reading(95, "")}, nil); len(ch) != 0 {
		t.Fatalf("opened on first sample: %+v", ch)
	}
	// A dip resets the confirmation.
	e.Evaluate(1, nil, []Reading{reading(10, "")}, nil)
	if ch := e.Evaluate(1, nil, []Reading{reading(95, "")}, nil); len(ch) != 0 {
		t.Fatalf("flapping value opened an alert: %+v", ch)
	}
	ch := e.Evaluate(1, nil, []Reading{reading(95, "")}, nil)
	if len(ch) != 1 || ch[0].Event != entity.AlertEventOpened || ch[0].To != vo.SeverityCritical {
		t.Fatalf("got %+v", ch)
	}
}

func TestEvaluator_NoDuplicateForOpenAlert(t *testing.T) {
	e := NewEvaluator(1)
	open := []entity.Alert{{
		Kind:     vo.AlertCPU,
		Severity: vo.SeverityCritical,
		Value:    95,
	}}
	ch := e.Evaluate(1, open, []Reading{reading(96, vo.SeverityCritical)}, nil)
	if len(ch) != 1 || ch[0].Event != EventSeen || ch[0].Value != 96 {
		t.Fatalf("got %+v", ch)
	}
}

func TestEvaluator_LowersAndResolves(t *testing.T) {
	e := NewEvaluator(1)
	open := []entity.Alert{{
		Kind:     vo.AlertCPU,
		Severity: vo.SeverityCritical,
	}}
	ch := e.Evaluate(1, open, []Reading{reading(82, vo.SeverityCritical)}, nil)
	if ch[0].Event != entity.AlertEventLowered || ch[0].To != vo.SeverityWarning {
		t.Fatalf("got %+v", ch)
	}
	open[0].Severity = vo.SeverityWarning
	ch = e.Evaluate(1, open, []Reading{reading(10, vo.SeverityWarning)}, nil)
	if ch[0].Event != entity.AlertEventResolved {
		t.Fatalf("got %+v", ch)
	}
}

func TestEvaluator_ResolvesAbsentOnlyWhenAllowed(t *testing.T) {
	e := NewEvaluator(2)
	open := []entity.Alert{{
		Kind:     vo.AlertDisk,
		Resource: "/data",
		Severity: vo.SeverityWarning,
	}}
	if ch := e.Evaluate(1, open, nil, func(entity.Alert) bool { return false }); len(ch) != 0 {
		t.Fatalf("got %+v", ch)
	}
	ch := e.Evaluate(1, open, nil, func(a entity.Alert) bool { return a.Kind == vo.AlertDisk })
	if len(ch) != 1 || ch[0].Event != entity.AlertEventResolved {
		t.Fatalf("got %+v", ch)
	}
}

func TestEvaluator_ImmediateSkipsConfirmation(t *testing.T) {
	e := NewEvaluator(3)
	r := Reading{
		Kind:      vo.AlertUnavailable,
		Target:    vo.SeverityCritical,
		Immediate: true,
	}
	if ch := e.Evaluate(1, nil, []Reading{r}, nil); len(ch) != 1 || ch[0].Event != entity.AlertEventOpened {
		t.Fatalf("got %+v", ch)
	}
}

// A hysteresis at or above the warning level (possible after a global change
// that a server exception predates) must not keep an alert open forever.
func TestClassify_OversizedHysteresisStillClears(t *testing.T) {
	low := Threshold{
		Warning:  10,
		Critical: 20,
	}
	if got := Classify(0, low, 10, vo.SeverityWarning); got != vo.SeverityNone {
		t.Fatalf("got %s at 0%%: the alert can never clear", got)
	}
	if got := Classify(6, low, 10, vo.SeverityWarning); got != vo.SeverityWarning {
		t.Fatalf("got %s: hysteresis must still hold (clamped to half the warning level)", got)
	}
}
