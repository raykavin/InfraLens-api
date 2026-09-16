package monitoring

import (
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Criteria are the confirmation rules for availability transitions.
type Criteria struct {
	ConfirmFailures    int // consecutive failures that open an incident
	RecoverySuccesses  int // consecutive successes that resolve it
	PartialCollections int // consecutive partial results that raise a collection alert
}

// Observation is the outcome of one collection attempt.
type Observation struct {
	At       time.Time
	Result   vo.CollectionResult
	Category vo.ErrorCategory
}

// Decision tells the caller which incident changes to persist after
// Observe updated the status.
type Decision struct {
	OpenIncident    bool // confirm a new incident (caller sets OpenIncidentID)
	ResolveIncident bool // close the open incident as recovered
	CountFailure    bool // add a failure to the open incident
}

// Observe applies one collection outcome to the status. Streak counters
// live in the status row, so a restart resumes them instead of opening a
// duplicate incident.
//
// The displayed state follows the evidence:
//   - a server that never had a successful collection shows the failure
//     at once but opens no incident (nothing proves it was ever up);
//   - without an open incident, a success/partial result is shown at once;
//     a failure is shown at once only when nothing was known before
//     (pending), otherwise the previous state holds until confirmation;
//   - with an open incident, the failure state holds until
//     RecoverySuccesses consecutive successes resolve it.
func Observe(st *entity.ServerStatus, o Observation, c Criteria) Decision {
	var d Decision
	at := o.At
	st.LastCollectionAt = &at
	st.LastResult = o.Result
	st.LastErrorCategory = o.Category
	st.LastErrorMessage = o.Category.Message()

	if o.Result == vo.ResultFailure {
		st.ConsecutiveFailures++
		st.ConsecutiveSuccesses = 0
		st.LastFailureAt = &at
		if st.FirstFailureAt == nil {
			st.FirstFailureAt = &at
		}
		failState := vo.AvailabilityUnreachable
		if o.Category.IsConfiguration() {
			failState = vo.AvailabilityAuthError
		}
		switch {
		case st.OpenIncidentID != nil:
			d.CountFailure = true
			st.State = failState
		case st.LastSuccessAt == nil:
			// Never reached: a setup problem, not an observed outage.
			st.State = failState
		case st.ConsecutiveFailures >= c.ConfirmFailures:
			d.OpenIncident = true
			st.State = failState
		case st.State == vo.AvailabilityPending || st.State == "":
			st.State = failState
		}
		return d
	}

	okState := vo.AvailabilityUp
	if o.Result == vo.ResultPartial {
		okState = vo.AvailabilityDegraded
		st.ConsecutivePartials++
	} else {
		st.ConsecutivePartials = 0
	}
	st.ConsecutiveSuccesses++
	st.LastSuccessAt = &at

	if st.OpenIncidentID != nil && st.ConsecutiveSuccesses < c.RecoverySuccesses {
		return d // still recovering: keep the failure state
	}
	if st.OpenIncidentID != nil {
		d.ResolveIncident = true
		st.OpenIncidentID = nil
	}
	st.ConsecutiveFailures = 0
	st.FirstFailureAt = nil
	st.State = okState
	return d
}

// ResetForDisabled puts the status in the disabled state; streaks restart
// when monitoring is enabled again.
func ResetForDisabled(st *entity.ServerStatus) {
	st.State = vo.AvailabilityDisabled
	st.ConsecutiveFailures = 0
	st.ConsecutiveSuccesses = 0
	st.ConsecutivePartials = 0
	st.FirstFailureAt = nil
	st.OpenIncidentID = nil
}
