package port

import (
	"context"
	"encoding/json"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/settings"
)

// Settings returns the operational settings in effect. They change at
// runtime ("Configurações gerais"), so read them at each use instead of
// copying them at startup.
type Settings interface {
	Current() settings.Snapshot
}

// SettingsRecord is a stored set of overrides and who saved it last.
type SettingsRecord struct {
	Overrides settings.Overrides
	UpdatedAt time.Time
	UpdatedBy string
}

// SettingsRepository stores the global overrides and the server exceptions.
type SettingsRepository interface {
	// Global returns the global overrides (a zero record when never saved).
	Global(ctx context.Context) (SettingsRecord, error)
	SaveGlobal(ctx context.Context, r SettingsRecord) error
	// Servers returns the exceptions of every server that has them.
	Servers(ctx context.Context) (map[uint]SettingsRecord, error)
	// SaveServer stores a server's exceptions; empty overrides delete them.
	SaveServer(ctx context.Context, serverID uint, r SettingsRecord) error
}

// Preferences is a user's preference document: key → JSON value.
type Preferences map[string]json.RawMessage

// PreferenceRepository stores the personal UI preferences of each user.
type PreferenceRepository interface {
	// Get returns the user's document ({} and a zero time when never saved).
	Get(ctx context.Context, userID uint) (Preferences, time.Time, error)
	// GetForUpdate is Get inside a transaction: the user's row stays locked
	// until it ends, even on the first save, so concurrent changes merge.
	GetForUpdate(ctx context.Context, userID uint) (Preferences, time.Time, error)
	Save(ctx context.Context, userID uint, p Preferences, at time.Time) error
}
