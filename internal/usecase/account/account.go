package account

import (
	"regexp"
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

// Limits of a preference document. Values are opaque to the API (the SPA
// validates what it reads back); the limits keep the row small.
const (
	maxKeys      = 50
	maxValueSize = 16 << 10
	maxDocSize   = 64 << 10
)

var keyPattern = regexp.MustCompile(`^[a-z][a-zA-Z0-9_.-]{0,63}$`)

// Service reads and changes personal preferences.
type Service struct {
	Repo port.PreferenceRepository
	Tx   port.TransactionRunner
	Now  func() time.Time
}

// Preferences is a user's document and when it last changed.
type Preferences struct {
	Values    port.Preferences
	UpdatedAt *time.Time
}

func wrap(p port.Preferences, at time.Time) Preferences {
	out := Preferences{Values: p}
	if !at.IsZero() {
		out.UpdatedAt = &at
	}
	return out
}
