package docker

import "time"

// Event kinds of the container lifecycle.
const (
	EventDiscovered    = "discovered"
	EventStarted       = "started"
	EventStopped       = "stopped"
	EventRestarted     = "restarted"
	EventHealthChanged = "health_changed"
	EventStateChanged  = "state_changed"
	EventRemoved       = "removed"
	EventRecreated     = "recreated"
)

// Event sources: SourceDocker when the time comes from Docker's own
// timestamps (StartedAt/FinishedAt), SourcePoll when the change was only
// noticed between two collections; it then happened somewhere in
// (NotBefore, OccurredAt] and no exact time is claimed.
const (
	SourceDocker = "docker"
	SourcePoll   = "poll"
)

// Event is one lifecycle change.
type Event struct {
	Kind       string
	Source     string
	OccurredAt time.Time
	NotBefore  *time.Time
	From       string
	To         string
	// Count is the number of restarts for EventRestarted and the exit
	// code for EventStopped.
	Count int
}

// PollEvent builds an event noticed between two collections.
func PollEvent(kind string, prevSeen, now time.Time, from, to string) Event {
	nb := prevSeen
	return Event{
		Kind:       kind,
		Source:     SourcePoll,
		OccurredAt: now,
		NotBefore:  &nb,
		From:       from,
		To:         to,
	}
}

// Transitions compares two inspections of the same container instance,
// prev taken at prevSeen and cur at now.
func Transitions(prev, cur Container, prevSeen, now time.Time) []Event {
	var out []Event
	wasRunning, isRunning := prev.State == StateRunning, cur.State == StateRunning
	startedChanged := cur.StartedAt != nil && (prev.StartedAt == nil || cur.StartedAt.After(*prev.StartedAt))
	// docker builds an event at a Docker timestamp when it is plausible
	// (inside the poll window), otherwise falls back to the poll window.
	docker := func(kind string, at *time.Time, from, to string) Event {
		if at == nil || at.After(now) || !at.After(prevSeen) {
			return PollEvent(kind, prevSeen, now, from, to)
		}
		return Event{
			Kind:       kind,
			Source:     SourceDocker,
			OccurredAt: *at,
			From:       from,
			To:         to,
		}
	}

	restarts := cur.RestartCount - prev.RestartCount
	handled := false
	switch {
	case restarts > 0 || (wasRunning && isRunning && startedChanged):
		e := docker(EventRestarted, cur.StartedAt, prev.State, cur.State)
		e.Count = max(restarts, 1)
		out, handled = append(out, e), isRunning
	case !wasRunning && isRunning:
		out, handled = append(out, docker(EventStarted, cur.StartedAt, prev.State, cur.State)), true
	case wasRunning && (cur.State == StateExited || cur.State == StateDead):
		e := docker(EventStopped, cur.FinishedAt, prev.State, cur.State)
		if cur.ExitCode != nil {
			e.Count = *cur.ExitCode
		}
		out, handled = append(out, e), true
	}
	if !handled && prev.State != cur.State {
		out = append(out, PollEvent(EventStateChanged, prevSeen, now, prev.State, cur.State))
	}
	if prev.Health != cur.Health && prev.Health != "" && cur.Health != "" {
		out = append(out, PollEvent(EventHealthChanged, prevSeen, now, prev.Health, cur.Health))
	}
	return out
}
