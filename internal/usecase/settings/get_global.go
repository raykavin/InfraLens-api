package settings

import ds "github.com/raykavin/infra-lens/internal/domain/settings"

// Global returns every setting with its default and override.
func (s *Service) Global() View {
	st := s.load()
	v := View{
		UpdatedBy: st.global.UpdatedBy,
		Problem:   st.problem,
	}
	if !st.global.UpdatedAt.IsZero() {
		v.UpdatedAt = &st.global.UpdatedAt
	}
	for _, f := range ds.Fields {
		v.Fields = append(v.Fields, field(f, st.snap.Values, s.Defaults, st.global.Overrides))
	}
	return v
}
