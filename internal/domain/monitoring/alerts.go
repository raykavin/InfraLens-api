package monitoring

import (
	"fmt"
	"sync"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Threshold is a warning/critical pair in percent.
type Threshold struct {
	Warning  float64
	Critical float64
}

// Classify returns the severity of value with hysteresis: an alert already
// at a severity keeps it until the value drops hysteresis points below
// that severity's threshold.
func Classify(value float64, t Threshold, hysteresis float64, current vo.Severity) vo.Severity {
	if hysteresis >= t.Warning {
		hysteresis = t.Warning / 2 // validation forbids it; a later global change could still cause it, and the alert must be able to clear
	}
	switch {
	case value >= t.Critical:
		return vo.SeverityCritical
	case current == vo.SeverityCritical && value >= t.Critical-hysteresis:
		return vo.SeverityCritical
	case value >= t.Warning:
		return vo.SeverityWarning
	case current.Rank() >= 1 && value >= t.Warning-hysteresis:
		return vo.SeverityWarning
	}
	return vo.SeverityNone
}

// Reading is the evaluated state of one condition in a collection.
type Reading struct {
	Kind     vo.AlertKind
	Resource string
	Value    float64
	// Target is the severity the condition should have now.
	Target vo.Severity
	// Threshold is the threshold for Target (or the warning level when
	// Target is none), stored with the alert for context.
	Threshold float64
	// Immediate skips the min-consecutive confirmation (used for
	// availability, which is already confirmed by the incident rules).
	Immediate bool
	Message   string
}

// Change is what the caller must persist for one condition.
type Change struct {
	Kind      vo.AlertKind
	Resource  string
	From      vo.Severity
	To        vo.Severity
	Value     float64
	Threshold float64
	Message   string
	// Event is one of entity.AlertEvent* or "seen" (refresh the last
	// occurrence and value of an open alert without changing it).
	Event string
}

// EventSeen refreshes an open alert without a state change.
const EventSeen = "seen"

// Evaluator turns readings into alert changes, requiring a new severity
// to hold for MinConsecutive samples before applying it (anti-flapping).
// Pending confirmations are kept in memory: a restart only delays a
// change by a few samples and never duplicates an alert, since open
// alerts are loaded from the database.
type Evaluator struct {
	MinConsecutive int

	mu      sync.Mutex
	pending map[string]pendingChange
}

type pendingChange struct {
	target vo.Severity
	count  int
}

// NewEvaluator builds an Evaluator.
func NewEvaluator(minConsecutive int) *Evaluator {
	return &Evaluator{
		MinConsecutive: max(minConsecutive, 1),
		pending:        map[string]pendingChange{},
	}
}

// Evaluate compares readings with the open alerts of a server. Open alerts
// without a reading are resolved only when resolveAbsent returns true for
// them (e.g. a filesystem that is no longer mounted).
func (e *Evaluator) Evaluate(serverID uint, open []entity.Alert, readings []Reading, resolveAbsent func(entity.Alert) bool) []Change {
	e.mu.Lock()
	defer e.mu.Unlock()

	current := map[string]entity.Alert{}
	for _, a := range open {
		current[conditionKey(serverID, a.Kind, a.Resource)] = a
	}

	var changes []Change
	seen := map[string]bool{}
	for _, r := range readings {
		key := conditionKey(serverID, r.Kind, r.Resource)
		seen[key] = true
		from := vo.SeverityNone
		if a, ok := current[key]; ok {
			from = a.Severity
		}
		if r.Target == from {
			delete(e.pending, key)
			if from != vo.SeverityNone {
				changes = append(changes, change(r, from, EventSeen))
			}
			continue
		}
		if !r.Immediate {
			p := e.pending[key]
			if p.target != r.Target {
				p = pendingChange{target: r.Target}
			}
			p.count++
			e.pending[key] = p
			if p.count < e.MinConsecutive {
				if from != vo.SeverityNone {
					changes = append(changes, change(r, from, EventSeen))
				}
				continue
			}
		}
		delete(e.pending, key)
		changes = append(changes, change(r, from, eventFor(from, r.Target)))
	}

	for key, a := range current {
		if seen[key] || resolveAbsent == nil || !resolveAbsent(a) {
			continue
		}
		delete(e.pending, key)
		changes = append(changes, Change{
			Kind:      a.Kind,
			Resource:  a.Resource,
			From:      a.Severity,
			To:        vo.SeverityNone,
			Value:     a.Value,
			Threshold: a.Threshold,
			Event:     entity.AlertEventResolved,
			Message:   "Condition no longer reported",
		})
	}
	return changes
}

// SetMinConsecutive changes the samples a new severity must hold; pending
// confirmations keep their count.
func (e *Evaluator) SetMinConsecutive(n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.MinConsecutive = max(n, 1)
}

// Forget drops pending confirmations of a server (disabled or archived).
func (e *Evaluator) Forget(serverID uint) {
	e.mu.Lock()
	defer e.mu.Unlock()
	prefix := fmt.Sprintf("%d|", serverID)
	for k := range e.pending {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(e.pending, k)
		}
	}
}

func change(r Reading, from vo.Severity, event string) Change {
	to := r.Target
	if event == EventSeen {
		to = from
	}
	return Change{
		Kind:      r.Kind,
		Resource:  r.Resource,
		From:      from,
		To:        to,
		Value:     r.Value,
		Threshold: r.Threshold,
		Message:   r.Message,
		Event:     event,
	}
}

func eventFor(from, to vo.Severity) string {
	switch {
	case from == vo.SeverityNone:
		return entity.AlertEventOpened
	case to == vo.SeverityNone:
		return entity.AlertEventResolved
	case to.Rank() > from.Rank():
		return entity.AlertEventEscalated
	}
	return entity.AlertEventLowered
}

func conditionKey(serverID uint, kind vo.AlertKind, resource string) string {
	return fmt.Sprintf("%d|%s|%s", serverID, kind, resource)
}
