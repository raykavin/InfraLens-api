package settings

import (
	"context"
	"time"

	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
)

// UpdateServer replaces a server's exceptions (empty removes them). They
// are checked against the global values in effect (the hysteresis), and
// expected works as in UpdateGlobal.
func (s *Service) UpdateServer(ctx context.Context, serverID uint, o ds.Overrides, expected *time.Time) (View, error) {
	srv, err := s.Servers.GetByID(ctx, serverID)
	if err != nil {
		return View{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	if stale(expected, st.servers[serverID].UpdatedAt) {
		return View{}, ErrChanged
	}
	if err := ds.ValidateServer(o, st.snap.Alerts.Hysteresis); err != nil {
		return View{}, err
	}
	rec := port.SettingsRecord{
		Overrides: o,
		UpdatedAt: s.now(),
		UpdatedBy: actor(ctx),
	}
	before := st.snap.For(serverID)
	after, _ := st.snap.Apply(o, true) // global values + exceptions; validated above
	if err := s.Repo.SaveServer(ctx, serverID, rec); err != nil {
		s.Audit.Record(ctx, "server.settings.update", "server", &srv.ID, srv.Name, err, describe(before, after))
		return View{}, err
	}
	servers := make(map[uint]port.SettingsRecord, len(st.servers)+1)
	for id, r := range st.servers {
		servers[id] = r
	}
	if len(o) == 0 {
		delete(servers, serverID)
	} else {
		servers[serverID] = rec
	}
	s.publish(&state{
		global:  st.global,
		servers: servers,
		problem: st.problem,
	}, st.snap.Values)
	s.Audit.Record(ctx, "server.settings.update", "server", &srv.ID, srv.Name, nil, describe(before, after))
	s.Events.Publish(port.Event{
		Type:     port.EventSettingsChanged,
		ServerID: serverID,
		At:       rec.UpdatedAt,
	})
	return s.serverView(serverID), nil
}
