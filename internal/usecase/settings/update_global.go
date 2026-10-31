package settings

import (
	"context"
	"time"

	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
)

// UpdateGlobal replaces the global overrides. Values equal to config.yml
// are not stored, so the key keeps following the configuration file.
// expected is the updated_at the change was based on (nil skips the
// check): if someone saved after it, ErrChanged is returned instead of
// overwriting their change.
func (s *Service) UpdateGlobal(ctx context.Context, o ds.Overrides, expected *time.Time) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	if stale(expected, st.global.UpdatedAt) {
		return View{}, ErrChanged
	}
	values, err := s.effective(o)
	if err != nil {
		return View{}, err
	}
	kept := ds.Overrides{}
	defaults := s.Defaults.Flatten()
	for k, x := range o {
		if x != defaults[k] {
			kept[k] = x
		}
	}
	rec := port.SettingsRecord{
		Overrides: kept,
		UpdatedAt: s.now(),
		UpdatedBy: actor(ctx),
	}
	changed := describe(st.snap.Values, values)
	if err := s.Repo.SaveGlobal(ctx, rec); err != nil {
		s.Audit.Record(ctx, "settings.update", "settings", nil, "Configurações gerais", err, changed)
		return View{}, err
	}
	s.publish(&state{
		global:  rec,
		servers: st.servers,
	}, values)
	s.Audit.Record(ctx, "settings.update", "settings", nil, "Configurações gerais", nil, changed)
	s.Events.Publish(port.Event{
		Type: port.EventSettingsChanged,
		At:   rec.UpdatedAt,
	})
	return s.Global(), nil
}
