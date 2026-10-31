package settings

import (
	"context"

	ds "github.com/raykavin/infra-lens/internal/domain/settings"
)

// Server returns the settings that accept server exceptions, for one server.
func (s *Service) Server(ctx context.Context, serverID uint) (View, error) {
	if _, err := s.Servers.GetByID(ctx, serverID); err != nil {
		return View{}, err
	}
	return s.serverView(serverID), nil
}

func (s *Service) serverView(serverID uint) View {
	st := s.load()
	rec := st.servers[serverID]
	v := View{UpdatedBy: rec.UpdatedBy}
	if !rec.UpdatedAt.IsZero() {
		v.UpdatedAt = &rec.UpdatedAt
	}
	for _, f := range ds.Fields {
		if f.PerServer {
			v.Fields = append(v.Fields, field(f, st.snap.For(serverID), st.snap.Values, rec.Overrides))
		}
	}
	return v
}
