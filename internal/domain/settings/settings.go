package settings

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Unit is how a value is written in overrides and shown in the UI.
type Unit string

// Units of the settings.
const (
	Seconds Unit = "seconds"
	Percent Unit = "percent"
	Count   Unit = "count"
	Points  Unit = "points" // percentage points (hysteresis)
	Flag    Unit = "flag"   // on (1) or off (0)
)

// Monitoring holds the host collection settings. PersistentConnections
// chooses between a new SSH connection at every collection and one
// connection per server kept open between collections, checked every
// KeepaliveInterval and replaced by a new login after ConnectionMaxAge.
type Monitoring struct {
	CollectInterval, ConnectTimeout, CommandTimeout   time.Duration
	MaxConcurrent, ConfirmFailures, RecoverySuccesses int
	PersistentConnections                             bool
	KeepaliveInterval, ConnectionMaxAge               time.Duration
}

// Alerts holds the host alert thresholds and the anti-flapping settings.
type Alerts struct {
	CPU, Memory, Swap, Disk, Inodes dm.Threshold
	Hysteresis                      float64
	MinConsecutive                  int
	PartialCollections              int
}

// Thresholds returns the host thresholds by alert kind.
func (a Alerts) Thresholds() map[vo.AlertKind]dm.Threshold {
	return map[vo.AlertKind]dm.Threshold{vo.AlertCPU: a.CPU, vo.AlertMemory: a.Memory, vo.AlertSwap: a.Swap,
		vo.AlertDisk: a.Disk, vo.AlertInodes: a.Inodes}
}

// DockerAlerts holds the container alert thresholds. Unhealthy says
// whether a failing health check raises an alert; each container may
// decide otherwise (entity.ContainerPolicy.UnhealthyAlerts).
type DockerAlerts struct {
	CPU, Memory, Restarts dm.Threshold
	RestartWindow         time.Duration
	Unhealthy             bool
}

// Docker holds the container collection settings.
type Docker struct {
	CollectInterval, CommandTimeout time.Duration
	MaxConcurrent, ConfirmFailures  int
	Alerts                          DockerAlerts
}

// Retention holds how long history is kept and how often it is pruned.
type Retention struct{ Metrics, Events, Deliveries, CleanupInterval time.Duration }

// Notifications holds the limits every webhook stays within.
type Notifications struct {
	WebhookMaxTimeout time.Duration
	MaxAttempts       int
}

// Values is one complete set of operational settings.
type Values struct {
	Monitoring    Monitoring
	Alerts        Alerts
	Docker        Docker
	Retention     Retention
	Notifications Notifications
}

// Overrides maps keys to values (durations in seconds); only overridden
// keys are present.
type Overrides map[string]float64

// Field describes one administrable setting.
type Field struct {
	Key       string
	Unit      Unit
	PerServer bool // may also be overridden per server
	get       func(*Values) float64
	set       func(*Values, float64)
}

// Get returns the field's value in v.
func (f Field) Get(v Values) float64 { return f.get(&v) }

func duration(key string, p func(*Values) *time.Duration) Field {
	return Field{
		Key:  key,
		Unit: Seconds,
		get:  func(v *Values) float64 { return p(v).Seconds() },
		set:  func(v *Values, x float64) { *p(v) = time.Duration(x) * time.Second },
	}
}

func count(key string, p func(*Values) *int) Field {
	return Field{
		Key:  key,
		Unit: Count,
		get:  func(v *Values) float64 { return float64(*p(v)) },
		set:  func(v *Values, x float64) { *p(v) = int(x) },
	}
}

func number(key string, unit Unit, perServer bool, p func(*Values) *float64) Field {
	return Field{
		Key:       key,
		Unit:      unit,
		PerServer: perServer,
		get:       func(v *Values) float64 { return *p(v) },
		set:       func(v *Values, x float64) { *p(v) = x },
	}
}

func flag(key string, p func(*Values) *bool) Field {
	return Field{
		Key:  key,
		Unit: Flag,
		get: func(v *Values) float64 {
			if *p(v) {
				return 1
			}
			return 0
		},
		set: func(v *Values, x float64) { *p(v) = x == 1 },
	}
}

func threshold(prefix string, unit Unit, perServer bool, p func(*Values) *dm.Threshold) []Field {
	return []Field{
		number(prefix+".warning", unit, perServer, func(v *Values) *float64 { return &p(v).Warning }),
		number(prefix+".critical", unit, perServer, func(v *Values) *float64 { return &p(v).Critical }),
	}
}

// Fields lists every administrable setting, in display order.
var Fields = func() []Field {
	f := []Field{
		flag("monitoring.persistent_connections", func(v *Values) *bool { return &v.Monitoring.PersistentConnections }),
		duration("monitoring.collect_interval", func(v *Values) *time.Duration { return &v.Monitoring.CollectInterval }),
		duration("monitoring.connect_timeout", func(v *Values) *time.Duration { return &v.Monitoring.ConnectTimeout }),
		duration("monitoring.command_timeout", func(v *Values) *time.Duration { return &v.Monitoring.CommandTimeout }),
		count("monitoring.max_concurrent", func(v *Values) *int { return &v.Monitoring.MaxConcurrent }),
		duration("monitoring.keepalive_interval", func(v *Values) *time.Duration { return &v.Monitoring.KeepaliveInterval }),
		duration("monitoring.connection_max_age", func(v *Values) *time.Duration { return &v.Monitoring.ConnectionMaxAge }),
		count("monitoring.confirm_failures", func(v *Values) *int { return &v.Monitoring.ConfirmFailures }),
		count("monitoring.recovery_successes", func(v *Values) *int { return &v.Monitoring.RecoverySuccesses }),
	}
	f = append(f, threshold("alerts.cpu", Percent, true, func(v *Values) *dm.Threshold { return &v.Alerts.CPU })...)
	f = append(f, threshold("alerts.memory", Percent, true, func(v *Values) *dm.Threshold { return &v.Alerts.Memory })...)
	f = append(f, threshold("alerts.swap", Percent, true, func(v *Values) *dm.Threshold { return &v.Alerts.Swap })...)
	f = append(f, threshold("alerts.disk", Percent, true, func(v *Values) *dm.Threshold { return &v.Alerts.Disk })...)
	f = append(f, threshold("alerts.inodes", Percent, true, func(v *Values) *dm.Threshold { return &v.Alerts.Inodes })...)
	f = append(f,
		number("alerts.hysteresis", Points, false, func(v *Values) *float64 { return &v.Alerts.Hysteresis }),
		count("alerts.min_consecutive", func(v *Values) *int { return &v.Alerts.MinConsecutive }),
		count("alerts.partial_collections", func(v *Values) *int { return &v.Alerts.PartialCollections }),
		duration("docker.collect_interval", func(v *Values) *time.Duration { return &v.Docker.CollectInterval }),
		duration("docker.command_timeout", func(v *Values) *time.Duration { return &v.Docker.CommandTimeout }),
		count("docker.max_concurrent", func(v *Values) *int { return &v.Docker.MaxConcurrent }),
		count("docker.confirm_failures", func(v *Values) *int { return &v.Docker.ConfirmFailures }),
	)
	f = append(f, threshold("docker.alerts.cpu", Percent, false, func(v *Values) *dm.Threshold { return &v.Docker.Alerts.CPU })...)
	f = append(f, threshold("docker.alerts.memory", Percent, false, func(v *Values) *dm.Threshold { return &v.Docker.Alerts.Memory })...)
	f = append(f, threshold("docker.alerts.restarts", Count, false, func(v *Values) *dm.Threshold { return &v.Docker.Alerts.Restarts })...)
	return append(f,
		duration("docker.alerts.restart_window", func(v *Values) *time.Duration { return &v.Docker.Alerts.RestartWindow }),
		flag("docker.alerts.unhealthy", func(v *Values) *bool { return &v.Docker.Alerts.Unhealthy }),
		duration("retention.metrics", func(v *Values) *time.Duration { return &v.Retention.Metrics }),
		duration("retention.events", func(v *Values) *time.Duration { return &v.Retention.Events }),
		duration("retention.deliveries", func(v *Values) *time.Duration { return &v.Retention.Deliveries }),
		duration("retention.cleanup_interval", func(v *Values) *time.Duration { return &v.Retention.CleanupInterval }),
		duration("notifications.webhook_max_timeout", func(v *Values) *time.Duration { return &v.Notifications.WebhookMaxTimeout }),
		count("notifications.max_attempts", func(v *Values) *int { return &v.Notifications.MaxAttempts }),
	)
}()

var byKey = func() map[string]Field {
	m := make(map[string]Field, len(Fields))
	for _, f := range Fields {
		m[f.Key] = f
	}
	return m
}()

// Apply returns v with the overrides applied, checking keys and value
// types but not the rules between fields (see Validate). With perServer,
// only fields that accept server exceptions are allowed.
func (v Values) Apply(o Overrides, perServer bool) (Values, error) {
	verr := &errs.ValidationError{}
	for _, key := range sortedKeys(o) {
		f, ok := byKey[key]
		x := o[key]
		switch {
		case !ok || (perServer && !f.PerServer):
			verr.Add(key, "is not an administrable setting")
		case math.IsNaN(x) || math.IsInf(x, 0) || x < 0 || x > 1e9:
			verr.Add(key, "is invalid")
		case (f.Unit == Seconds || f.Unit == Count) && x != math.Trunc(x):
			verr.Add(key, "must be a whole number")
		case f.Unit == Flag && x != 0 && x != 1:
			verr.Add(key, "must be 0 (off) or 1 (on)")
		default:
			f.set(&v, x)
		}
	}
	return v, verr.OrNil()
}

// Upper bounds keep a typo (an interval of days) from stalling collections
// and keep derived durations far from overflowing.
const (
	maxInterval  = 24 * time.Hour
	maxTimeout   = 10 * time.Minute
	maxRetention = 3650 * 24 * time.Hour
	maxCount     = 100

	// minCollectInterval is the shortest host collection interval; each
	// collection runs a command on the server.
	minCollectInterval = 5 * time.Second
)

// Validate checks the ranges and the rules between fields: thresholds in
// order and above the hysteresis (or an alert could never clear), no
// collection lasting longer than its interval and the minimum windows. A
// host collection lasts its connection and its command, or only the
// command when the connection stays open (a reconnection may then delay
// the next collection, never overlap it). The minimums match the
// config.yml validation.
func (v Values) Validate() error {
	e := &errs.ValidationError{}
	m, d, r := v.Monitoring, v.Docker, v.Retention
	if within(e, "monitoring.collect_interval", m.CollectInterval, minCollectInterval, maxInterval) {
		switch {
		case m.PersistentConnections && m.CommandTimeout >= m.CollectInterval:
			e.Add("monitoring.collect_interval", "must be longer than the command timeout")
		case !m.PersistentConnections && m.ConnectTimeout+m.CommandTimeout >= m.CollectInterval:
			e.Add("monitoring.collect_interval", "must be longer than the connect and command timeouts together")
		}
	}
	within(e, "monitoring.connect_timeout", m.ConnectTimeout, time.Second, maxTimeout)
	within(e, "monitoring.command_timeout", m.CommandTimeout, time.Second, maxTimeout)
	between(e, "monitoring.max_concurrent", m.MaxConcurrent, 1, 1000)
	within(e, "monitoring.keepalive_interval", m.KeepaliveInterval, 5*time.Second, maxTimeout)
	within(e, "monitoring.connection_max_age", m.ConnectionMaxAge, time.Minute, maxInterval)
	between(e, "monitoring.confirm_failures", m.ConfirmFailures, 1, maxCount)
	between(e, "monitoring.recovery_successes", m.RecoverySuccesses, 1, maxCount)

	a := v.Alerts
	for _, t := range []struct {
		key string
		t   dm.Threshold
	}{{"alerts.cpu", a.CPU}, {"alerts.memory", a.Memory}, {"alerts.swap", a.Swap}, {"alerts.disk", a.Disk},
		{"alerts.inodes", a.Inodes}, {"docker.alerts.cpu", d.Alerts.CPU}, {"docker.alerts.memory", d.Alerts.Memory}} {
		percentPair(e, t.key, t.t, a.Hysteresis)
	}
	if a.Hysteresis < 0 || a.Hysteresis >= 50 {
		e.Add("alerts.hysteresis", "must be at least 0 and below 50")
	}
	between(e, "alerts.min_consecutive", a.MinConsecutive, 1, maxCount)
	between(e, "alerts.partial_collections", a.PartialCollections, 1, maxCount)

	if within(e, "docker.collect_interval", d.CollectInterval, 10*time.Second, maxInterval) &&
		d.CommandTimeout >= d.CollectInterval {
		e.Add("docker.collect_interval", "must be longer than the Docker command timeout")
	}
	within(e, "docker.command_timeout", d.CommandTimeout, time.Second, maxTimeout)
	between(e, "docker.max_concurrent", d.MaxConcurrent, 1, 1000)
	between(e, "docker.confirm_failures", d.ConfirmFailures, 1, maxCount)
	switch rs := d.Alerts.Restarts; {
	case rs.Warning < 1:
		e.Add("docker.alerts.restarts.warning", "must be at least 1")
	case rs.Warning >= rs.Critical:
		e.Add("docker.alerts.restarts.warning", "must be below the critical level")
	case rs.Critical > 1000:
		e.Add("docker.alerts.restarts.critical", "must be at most 1000")
	}
	within(e, "docker.alerts.restart_window", d.Alerts.RestartWindow, time.Minute, 7*24*time.Hour)

	within(e, "retention.metrics", r.Metrics, time.Hour, maxRetention)
	within(e, "retention.events", r.Events, time.Hour, maxRetention)
	within(e, "retention.deliveries", r.Deliveries, time.Hour, maxRetention)
	within(e, "retention.cleanup_interval", r.CleanupInterval, time.Minute, maxInterval)

	n := v.Notifications
	within(e, "notifications.webhook_max_timeout", n.WebhookMaxTimeout, time.Second, time.Minute)
	between(e, "notifications.max_attempts", n.MaxAttempts, 1, 20)
	return e.OrNil()
}

// ValidateServer checks server exceptions against the global hysteresis:
// only host thresholds, each one set as a whole (warning and critical), so
// a later global change can never leave a server with an inverted pair.
func ValidateServer(o Overrides, hysteresis float64) error {
	if _, err := (Values{}).Apply(o, true); err != nil {
		return err
	}
	e := &errs.ValidationError{}
	for _, key := range sortedKeys(o) {
		prefix, level, _ := cutLast(key)
		w, hasW := o[prefix+".warning"]
		c, hasC := o[prefix+".critical"]
		switch {
		case !hasW || !hasC:
			e.Add(key, "must be set together with the other level")
		case level == "warning":
			percentPair(e, prefix, dm.Threshold{
				Warning:  w,
				Critical: c,
			}, hysteresis)
		}
	}
	return e.OrNil()
}

func cutLast(key string) (prefix, last string, ok bool) {
	i := strings.LastIndexByte(key, '.')
	if i < 0 {
		return key, "", false
	}
	return key[:i], key[i+1:], true
}

// Flatten returns every field of v by key.
func (v Values) Flatten() Overrides {
	out := make(Overrides, len(Fields))
	for _, f := range Fields {
		out[f.Key] = f.get(&v)
	}
	return out
}

// Diff returns the keys whose value differs between a and b, in display order.
func Diff(a, b Values) []string {
	var out []string
	for _, f := range Fields {
		if f.get(&a) != f.get(&b) {
			out = append(out, f.Key)
		}
	}
	return out
}

// Snapshot is what the collector reads: the effective global values and
// the effective values of each server with exceptions.
type Snapshot struct {
	Values
	servers map[uint]Values
}

// NewSnapshot applies server exceptions (validated when saved) over the
// global values.
func NewSnapshot(global Values, exceptions map[uint]Overrides) Snapshot {
	s := Snapshot{
		Values:  global,
		servers: make(map[uint]Values, len(exceptions)),
	}
	for id, o := range exceptions {
		if v, err := global.Apply(o, true); err == nil && len(o) > 0 {
			s.servers[id] = v
		}
	}
	return s
}

// Current makes a Snapshot a fixed settings source (tests, tools).
func (s Snapshot) Current() Snapshot { return s }

// For returns the values in effect for one server.
func (s Snapshot) For(serverID uint) Values {
	if v, ok := s.servers[serverID]; ok {
		return v
	}
	return s.Values
}

func percentPair(e *errs.ValidationError, key string, t dm.Threshold, hysteresis float64) {
	switch {
	case t.Warning <= 0:
		e.Add(key+".warning", "must be greater than 0")
	case t.Warning <= hysteresis:
		e.Add(key+".warning", "must be greater than the hysteresis ("+strconv.FormatFloat(hysteresis, 'f', -1, 64)+")")
	case t.Warning >= t.Critical:
		e.Add(key+".warning", "must be below the critical level")
	case t.Critical > 100:
		e.Add(key+".critical", "must be at most 100")
	}
}

// within checks lo <= d <= hi (reported in seconds) and returns whether it holds.
func within(e *errs.ValidationError, key string, d, lo, hi time.Duration) bool {
	if d < lo || d > hi {
		e.Add(key, fmt.Sprintf("must be between %d and %d", int64(lo.Seconds()), int64(hi.Seconds())))
		return false
	}
	return true
}

func between(e *errs.ValidationError, key string, n, lo, hi int) {
	if n < lo || n > hi {
		e.Add(key, fmt.Sprintf("must be between %d and %d", lo, hi))
	}
}

func sortedKeys(o Overrides) []string {
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
