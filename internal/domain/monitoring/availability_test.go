package monitoring

import (
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

var crit = Criteria{
	ConfirmFailures:    3,
	RecoverySuccesses:  2,
	PartialCollections: 3,
}

func obs(min int, r vo.CollectionResult, c vo.ErrorCategory) Observation {
	return Observation{
		At:       time.Date(2026, 1, 1, 0, min, 0, 0, time.UTC),
		Result:   r,
		Category: c,
	}
}

func TestObserve_ConfirmsIncidentAfterConsecutiveFailures(t *testing.T) {
	seen := time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC)
	st := &entity.ServerStatus{
		State:         vo.AvailabilityUp,
		LastSuccessAt: &seen,
	}
	for i := 1; i <= 2; i++ {
		if d := Observe(st, obs(i, vo.ResultFailure, vo.ErrTimeout), crit); d.OpenIncident {
			t.Fatalf("incident opened after %d failures", i)
		}
		if st.State != vo.AvailabilityUp {
			t.Fatalf("state changed before confirmation: %s", st.State)
		}
	}
	d := Observe(st, obs(3, vo.ResultFailure, vo.ErrTimeout), crit)
	if !d.OpenIncident || st.State != vo.AvailabilityUnreachable {
		t.Fatalf("expected confirmed incident, got %+v state=%s", d, st.State)
	}
	if st.FirstFailureAt == nil || st.FirstFailureAt.Minute() != 1 {
		t.Fatalf("first failure not kept: %v", st.FirstFailureAt)
	}
}

func TestObserve_RestartDoesNotDuplicateIncident(t *testing.T) {
	id := uint(7)
	// Status as persisted before a restart: incident already open.
	st := &entity.ServerStatus{
		State:               vo.AvailabilityUnreachable,
		ConsecutiveFailures: 5,
		OpenIncidentID:      &id,
	}
	d := Observe(st, obs(1, vo.ResultFailure, vo.ErrTimeout), crit)
	if d.OpenIncident || !d.CountFailure {
		t.Fatalf("got %+v", d)
	}
}

func TestObserve_RecoveryNeedsConsecutiveSuccesses(t *testing.T) {
	id := uint(1)
	st := &entity.ServerStatus{
		State:               vo.AvailabilityUnreachable,
		ConsecutiveFailures: 3,
		OpenIncidentID:      &id,
	}
	if d := Observe(st, obs(1, vo.ResultSuccess, ""), crit); d.ResolveIncident || st.State != vo.AvailabilityUnreachable {
		t.Fatalf("resolved too early: %+v %s", d, st.State)
	}
	// A failure in between restarts the success streak.
	Observe(st, obs(2, vo.ResultFailure, vo.ErrTimeout), crit)
	Observe(st, obs(3, vo.ResultSuccess, ""), crit)
	d := Observe(st, obs(4, vo.ResultSuccess, ""), crit)
	if !d.ResolveIncident || st.State != vo.AvailabilityUp || st.OpenIncidentID != nil || st.ConsecutiveFailures != 0 {
		t.Fatalf("not resolved: %+v %+v", d, st)
	}
}

func TestObserve_StatesByCause(t *testing.T) {
	tests := []struct {
		name string
		o    Observation
		want vo.Availability
	}{
		{"auth failure is a configuration error", obs(1, vo.ResultFailure, vo.ErrAuthFailed), vo.AvailabilityAuthError},
		{"host key mismatch is a configuration error", obs(1, vo.ResultFailure, vo.ErrHostKeyMismatch), vo.AvailabilityAuthError},
		{"refused connection is unreachable", obs(1, vo.ResultFailure, vo.ErrConnectionRefused), vo.AvailabilityUnreachable},
		{"partial result is degraded", obs(1, vo.ResultPartial, ""), vo.AvailabilityDegraded},
		{"success is up", obs(1, vo.ResultSuccess, ""), vo.AvailabilityUp},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := &entity.ServerStatus{State: vo.AvailabilityPending}
			Observe(st, tt.o, crit)
			if st.State != tt.want {
				t.Fatalf("got %s, want %s", st.State, tt.want)
			}
		})
	}
}

func TestObserve_CountsPartials(t *testing.T) {
	st := &entity.ServerStatus{}
	Observe(st, obs(1, vo.ResultPartial, ""), crit)
	Observe(st, obs(2, vo.ResultPartial, ""), crit)
	if st.ConsecutivePartials != 2 {
		t.Fatalf("partials %d", st.ConsecutivePartials)
	}
	Observe(st, obs(3, vo.ResultSuccess, ""), crit)
	if st.ConsecutivePartials != 0 {
		t.Fatal("success must reset partials")
	}
}

func TestObserve_NeverReachedOpensNoIncident(t *testing.T) {
	st := &entity.ServerStatus{State: vo.AvailabilityPending}
	for i := 1; i <= 5; i++ {
		if d := Observe(st, obs(i, vo.ResultFailure, vo.ErrAuthFailed), crit); d.OpenIncident {
			t.Fatal("incident opened for a server never reached")
		}
	}
	if st.State != vo.AvailabilityAuthError {
		t.Fatalf("state %s", st.State)
	}
}
