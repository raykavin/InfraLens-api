package settings

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// Service holds the settings in effect and changes them.
type Service struct {
	Repo     port.SettingsRepository
	Servers  port.ServerRepository
	Defaults ds.Values // config.yml
	Audit    *audit.Recorder
	Events   port.EventPublisher
	Log      port.Logger
	Now      func() time.Time
	// OnChange receives every new snapshot, for parts that keep their own
	// copy (SSH timeouts, anti-flapping samples).
	OnChange func(ds.Snapshot)

	mu    sync.Mutex // serializes changes
	state atomic.Pointer[state]
}

type state struct {
	snap    ds.Snapshot
	global  port.SettingsRecord
	servers map[uint]port.SettingsRecord
	problem string // why the stored global overrides are not applied
}

var _ port.Settings = (*Service)(nil)

// ErrChanged reports that someone saved after the version a change was
// based on; the client reloads and applies its change again.
var ErrChanged = errors.New("settings changed since they were read")

// FieldView is one setting as the UI shows it.
type FieldView struct {
	Key       string
	Unit      ds.Unit
	PerServer bool
	Value     float64  // in effect
	Inherited float64  // what applies without an override: config.yml, or the global value for a server
	Override  *float64 // nil when inherited
}

// View is a set of settings with the last change.
type View struct {
	Fields    []FieldView
	UpdatedAt *time.Time
	UpdatedBy string
	// Problem explains stored overrides that could not be applied at
	// startup (e.g. config.yml changed); config.yml values apply meanwhile.
	Problem string
}

// Load reads the stored overrides. Call it once at startup, before the
// collector starts.
func (s *Service) Load(ctx context.Context) error {
	global, err := s.Repo.Global(ctx)
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	servers, err := s.Repo.Servers(ctx)
	if err != nil {
		return fmt.Errorf("load server settings: %w", err)
	}
	st := &state{
		global:  global,
		servers: servers,
	}
	values, err := s.effective(global.Overrides)
	if err != nil {
		st.problem = err.Error()
		s.Log.WithError(err).Warn("stored settings do not fit the configuration file; using the configuration file values")
		values = s.Defaults
	}
	s.publish(st, values)
	return nil
}

// Current implements port.Settings.
func (s *Service) Current() ds.Snapshot {
	if st := s.state.Load(); st != nil {
		return st.snap
	}
	return ds.NewSnapshot(s.Defaults, nil)
}

// effective applies global overrides to the defaults and validates the result.
func (s *Service) effective(o ds.Overrides) (ds.Values, error) {
	v, err := s.Defaults.Apply(o, false)
	if err != nil {
		return ds.Values{}, err
	}
	return v, v.Validate()
}

func (s *Service) publish(st *state, global ds.Values) {
	exceptions := make(map[uint]ds.Overrides, len(st.servers))
	for id, r := range st.servers {
		exceptions[id] = r.Overrides
	}
	st.snap = ds.NewSnapshot(global, exceptions)
	s.state.Store(st)
	if s.OnChange != nil {
		s.OnChange(st.snap)
	}
}

// now is the time of a change at the database's precision, so the version a
// client read compares equal before and after a restart.
func (s *Service) now() time.Time { return s.Now().Truncate(time.Microsecond) }

// stale reports whether a change based on the version saved at expected
// would overwrite a later save. Without expected, the change overwrites.
func stale(expected *time.Time, saved time.Time) bool {
	return expected != nil && !expected.Equal(saved)
}

func (s *Service) load() *state {
	if st := s.state.Load(); st != nil {
		return st
	}
	return &state{
		snap:   ds.NewSnapshot(s.Defaults, nil),
		global: port.SettingsRecord{Overrides: ds.Overrides{}},
	}
}

func field(f ds.Field, effective, inherited ds.Values, o ds.Overrides) FieldView {
	v := FieldView{
		Key:       f.Key,
		Unit:      f.Unit,
		PerServer: f.PerServer,
		Value:     f.Get(effective),
		Inherited: f.Get(inherited),
	}
	if x, ok := o[f.Key]; ok {
		v.Override = &x
	}
	return v
}

// describe lists the changed values for the audit trail ("key: old → new").
func describe(before, after ds.Values) string {
	var parts []string
	b, a := before.Flatten(), after.Flatten()
	for _, key := range ds.Diff(before, after) {
		parts = append(parts, key+": "+num(b[key])+" → "+num(a[key]))
	}
	if len(parts) == 0 {
		return "no effective change"
	}
	return strings.Join(parts, "; ")
}

func num(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }

func actor(ctx context.Context) string {
	if a, ok := userctx.ActorFrom(ctx); ok {
		return a.Name
	}
	return ""
}
