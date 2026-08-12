package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	gconfig "github.com/raykavin/gobox/config"
)

// Options controls how the configuration is loaded.
type Options struct {
	// Path is the config file path (e.g. "/configs/api.yml").
	Path string

	// Defaults, when non-nil, is applied to the decoded config before
	// validation, filling in zero-valued optional fields.
	Defaults func(*Config)

	// Validate, when non-nil, checks cross-field invariants that
	// mapstructure cannot express. Each entry point supplies its own,
	// built from the ValidateX pieces below via Compose, since which
	// sections are actually required depends on which binary is loading
	// the file (e.g. cmd/api needs Server/OIDC, cmd/worker doesn't).
	// A nil Validate skips validation entirely.
	Validate func(*Config) error
}

// Load reads, applies defaults to, and validates the configuration file
// at opts.Path. It returns an error if the file is missing, malformed,
// or fails validation. The returned Config is safe to share and must not
// be mutated.
func Load(opts Options) (*Config, error) {
	if _, err := os.Stat(opts.Path); err != nil {
		return nil, fmt.Errorf("config file %q: %w", opts.Path, err)
	}

	ext := filepath.Ext(opts.Path)
	if ext == "" {
		return nil, fmt.Errorf("config file %q: missing extension", opts.Path)
	}

	lopts := gconfig.DefaultLoaderOptions[Config]()
	lopts.ConfigName = strings.TrimSuffix(filepath.Base(opts.Path), ext)
	lopts.ConfigType = ext[1:] // "yml"
	lopts.ConfigPaths = []string{filepath.Dir(opts.Path)}

	var cfg *Config
	var err error
	// Defaults run inside the validation hook so validators see the final
	// values instead of rejecting optional fields left blank.
	validate := func(c *Config) error {
		if opts.Defaults != nil {
			opts.Defaults(c)
		}
		if opts.Validate != nil {
			return opts.Validate(c)
		}
		return nil
	}

	cfg, err = gconfig.NewViper(lopts).LoadWithValidation(validate)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	return cfg, nil
}

// Compose combines several ValidateX functions into one, running them in
// order and stopping at the first error. Build the Validate an entry point
// passes to Load from this, e.g.:
//
// config.Compose(config.ValidateApplication, config.ValidateServer,
// config.ValidateOIDC, config.ValidateDatabases)
func Compose(validators ...func(*Config) error) func(*Config) error {
	return func(c *Config) error {
		for _, v := range validators {
			if v == nil {
				continue
			}
			if err := v(c); err != nil {
				return err
			}
		}
		return nil
	}
}

// ValidateAPI is the validation cmd/api runs, kept here so tests check the
// same list. OIDC comes right after the server, so a partly filled oidc
// section is reported as such. An empty one runs without SSO.
var ValidateAPI = Compose(ValidateApplication, ValidateServer, ValidateOIDC, ValidateOIDCFlow, ValidateDatabases,
	ValidatePostgres, ValidateMonitoring, ValidateAlerts, ValidateDocker, ValidateRetention, ValidateNotifications,
	ValidateSecurity)

// ValidateApplication checks Application's required fields. Every entry
// point needs this.
func ValidateApplication(c *Config) error {
	if c.Application.Name == "" {
		return fmt.Errorf("application.name is required")
	}
	return nil
}

// ValidateServer checks Server's required fields. Only entry points that
// run an HTTP server need this (cmd/api, cmd/web).
func ValidateServer(c *Config) error {
	if c.Server.ListenPort == 0 {
		return fmt.Errorf("server.listen_port is required")
	}
	if c.Server.ListenPort == c.Application.HealthServerListenPort {
		return fmt.Errorf("server.listen_port and application.health_server_listen_port must differ")
	}
	if tls := c.Server.TLS; tls != nil {
		if tls.Certificate == "" {
			return fmt.Errorf("server.tls.certificate is required when tls is set")
		}
		if tls.Key == "" {
			return fmt.Errorf("server.tls.key is required when tls is set")
		}
	}
	return nil
}

// ValidateOIDC checks that OIDC is configured. Only entry points that
// authenticate requests need this.
func ValidateOIDC(c *Config) error {
	o := c.OIDC
	// Without SSO only the session settings below apply.
	if o.Configured() {
		if o.IssuerURL == "" {
			return fmt.Errorf("oidc.issuer_url is required")
		}
		if o.ClientID == "" {
			return fmt.Errorf("oidc.client_id is required")
		}
		if len(o.RoleMapping.Viewer)+len(o.RoleMapping.Operator)+len(o.RoleMapping.Admin) == 0 {
			return fmt.Errorf("oidc.role_mapping must list at least one SSO role (users without a mapped role are denied)")
		}
	}
	switch strings.ToLower(o.CookieSameSite) {
	case "lax", "strict":
	case "none":
		if !o.CookieSecure {
			return fmt.Errorf("oidc.cookie_same_site none requires oidc.cookie_secure")
		}
	default:
		return fmt.Errorf("oidc.cookie_same_site must be lax, strict or none")
	}
	if c.Server.TLSEnabled() && !o.CookieSecure {
		return fmt.Errorf("oidc.cookie_secure must be true when server.tls is set")
	}
	if o.SessionIdleTimeout <= 0 || o.SessionAbsoluteTimeout < o.SessionIdleTimeout {
		return fmt.Errorf("oidc.session_idle_timeout must be > 0 and not above oidc.session_absolute_timeout")
	}
	if o.RevalidateInterval <= 0 || o.RevalidateInterval >= o.SessionIdleTimeout || o.RevalidateGrace < 0 {
		return fmt.Errorf("oidc.revalidate_interval must be > 0 and below oidc.session_idle_timeout; oidc.revalidate_grace >= 0")
	}
	return nil
}

// ValidateOIDCFlow checks the additional OIDC fields required to run the
// server-side Authorization Code login flow (see
// internal/adapter/inbound/http/handler/auth.go). Only cmd/api needs this;
// ValidateOIDC alone is enough for a process that only verifies tokens.
func ValidateOIDCFlow(c *Config) error {
	if !c.OIDC.Configured() {
		return nil // no login flow without SSO
	}
	if c.OIDC.ClientSecret == "" {
		return fmt.Errorf("oidc.client_secret is required")
	}
	if c.OIDC.RedirectURI == "" {
		return fmt.Errorf("oidc.redirect_uri is required")
	}
	if c.OIDC.PostLoginRedirectURI == "" {
		return fmt.Errorf("oidc.post_login_redirect_uri is required")
	}
	if c.OIDC.PostLogoutRedirectURI == "" {
		return fmt.Errorf("oidc.post_logout_redirect_uri is required")
	}
	return nil
}

// ValidateDatabases checks that the local database is configured. Every
// entry point that touches the database needs this.
func ValidateDatabases(c *Config) error {
	if c.Databases.Local.DSN == "" {
		return fmt.Errorf("databases.local.dsn is required")
	}
	return nil
}

// ApplyDefaults fills optional settings left blank with safe defaults.
func ApplyDefaults(c *Config) {
	o := &c.OIDC
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"openid", "profile", "email"}
	}
	if o.RolesClaim == "" {
		o.RolesClaim = "roles"
	}
	if o.SessionCookieName == "" {
		o.SessionCookieName = "il_session"
	}
	if o.CookiePath == "" {
		o.CookiePath = "/"
	}
	if o.CookieSameSite == "" {
		o.CookieSameSite = "lax"
	}
	if o.SessionIdleTimeout == 0 {
		o.SessionIdleTimeout = 8 * time.Hour
	}
	if o.SessionAbsoluteTimeout == 0 {
		o.SessionAbsoluteTimeout = 24 * time.Hour
	}
	if o.RevalidateInterval == 0 {
		o.RevalidateInterval = 5 * time.Minute
	}
	if o.RevalidateGrace == 0 {
		o.RevalidateGrace = 30 * time.Minute
	}
	if c.Server.Host == "" {
		c.Server.Host = "127.0.0.1"
	}
	if c.Application.HealthServerListenPort == 0 {
		c.Application.HealthServerListenPort = 3001
	}
	if c.Databases.Local.MigrationsPath == "" {
		c.Databases.Local.MigrationsPath = "migrations"
	}
	m := &c.Monitoring
	setDuration(&m.CollectInterval, time.Minute)
	setDuration(&m.ConnectTimeout, 10*time.Second)
	setDuration(&m.CommandTimeout, 20*time.Second)
	setDuration(&m.RefreshInterval, 10*time.Second)
	setInt(&m.MaxConcurrent, 10)
	setInt(&m.ConfirmFailures, 3)
	setInt(&m.RecoverySuccesses, 2)

	a := &c.Alerts
	setThreshold(&a.CPU, 85, 95)
	setThreshold(&a.Memory, 85, 95)
	setThreshold(&a.Swap, 50, 80)
	setThreshold(&a.Disk, 80, 90)
	setThreshold(&a.Inodes, 80, 90)
	if a.Hysteresis == 0 {
		a.Hysteresis = 5
	}
	setInt(&a.MinConsecutive, 2)
	setInt(&a.PartialCollections, 3)

	d := &c.Docker
	setDuration(&d.CollectInterval, m.CollectInterval)
	// Default stays below the interval so configs without a docker section load.
	setDuration(&d.CommandTimeout, min(time.Minute, d.CollectInterval*3/4))
	setInt(&d.MaxConcurrent, 4)
	setInt(&d.ConfirmFailures, 3)
	setThreshold(&d.Alerts.CPU, 85, 95)
	setThreshold(&d.Alerts.Memory, 85, 95)
	setThreshold(&d.Alerts.Restarts, 3, 10)
	setDuration(&d.Alerts.RestartWindow, 15*time.Minute)
	if d.Alerts.Unhealthy == nil {
		on := true
		d.Alerts.Unhealthy = &on
	}

	r := &c.Retention
	setDuration(&r.Metrics, 30*24*time.Hour)
	setDuration(&r.Events, 180*24*time.Hour)
	setDuration(&r.Deliveries, 30*24*time.Hour)
	setDuration(&r.CleanupInterval, time.Hour)

	n := &c.Notifications
	setDuration(&n.WebhookMaxTimeout, 10*time.Second)
	setInt(&n.MaxAttempts, 5)
}

func setDuration(d *time.Duration, def time.Duration) {
	if *d == 0 {
		*d = def
	}
}

func setInt(v *int, def int) {
	if *v == 0 {
		*v = def
	}
}

func setThreshold(t *Threshold, warning, critical float64) {
	if t.Warning == 0 && t.Critical == 0 {
		t.Warning, t.Critical = warning, critical
	}
}

// ValidatePostgres checks that the database is PostgreSQL, which the
// migrations and the time-series queries require.
func ValidatePostgres(c *Config) error {
	if c.Databases.Local.Dialector != "postgres" {
		return fmt.Errorf("databases.local.dialector must be \"postgres\"")
	}
	return nil
}

// ValidateMonitoring checks the collector settings.
func ValidateMonitoring(c *Config) error {
	m := c.Monitoring
	switch {
	case m.CollectInterval < 10*time.Second:
		return fmt.Errorf("monitoring.collect_interval must be at least 10s")
	case m.ConnectTimeout <= 0 || m.CommandTimeout <= 0:
		return fmt.Errorf("monitoring.connect_timeout and monitoring.command_timeout must be positive")
	case m.ConnectTimeout+m.CommandTimeout >= m.CollectInterval:
		return fmt.Errorf("monitoring.connect_timeout + monitoring.command_timeout must be shorter than monitoring.collect_interval")
	case m.MaxConcurrent < 1 || m.MaxConcurrent > 1000:
		return fmt.Errorf("monitoring.max_concurrent must be between 1 and 1000")
	case m.RefreshInterval < time.Second:
		return fmt.Errorf("monitoring.refresh_interval must be at least 1s")
	case m.ConfirmFailures < 1 || m.RecoverySuccesses < 1:
		return fmt.Errorf("monitoring.confirm_failures and monitoring.recovery_successes must be at least 1")
	}
	return nil
}

// ValidateAlerts checks that every threshold is a percentage with
// warning below critical.
func ValidateAlerts(c *Config) error {
	a := c.Alerts
	for name, t := range map[string]Threshold{
		"cpu": a.CPU, "memory": a.Memory, "swap": a.Swap, "disk": a.Disk, "inodes": a.Inodes,
	} {
		if t.Warning <= 0 || t.Critical > 100 || t.Warning >= t.Critical {
			return fmt.Errorf("alerts.%s: expected 0 < warning < critical <= 100", name)
		}
	}
	if a.Hysteresis < 0 || a.Hysteresis >= 50 {
		return fmt.Errorf("alerts.hysteresis must be between 0 and 50")
	}
	if a.MinConsecutive < 1 || a.PartialCollections < 1 {
		return fmt.Errorf("alerts.min_consecutive and alerts.partial_collections must be at least 1")
	}
	return nil
}

// ValidateDocker checks the container monitoring settings.
func ValidateDocker(c *Config) error {
	d := c.Docker
	switch {
	case d.CollectInterval < 10*time.Second:
		return fmt.Errorf("docker.collect_interval must be at least 10s")
	case d.CommandTimeout <= 0 || d.CommandTimeout >= d.CollectInterval:
		return fmt.Errorf("docker.command_timeout must be positive and shorter than docker.collect_interval")
	case d.MaxConcurrent < 1 || d.MaxConcurrent > 1000:
		return fmt.Errorf("docker.max_concurrent must be between 1 and 1000")
	case d.ConfirmFailures < 1:
		return fmt.Errorf("docker.confirm_failures must be at least 1")
	case d.Alerts.RestartWindow < time.Minute:
		return fmt.Errorf("docker.alerts.restart_window must be at least 1m")
	case d.Alerts.Restarts.Warning < 1 || d.Alerts.Restarts.Warning >= d.Alerts.Restarts.Critical:
		return fmt.Errorf("docker.alerts.restarts: expected 1 <= warning < critical")
	}
	for name, t := range map[string]Threshold{"cpu": d.Alerts.CPU, "memory": d.Alerts.Memory} {
		if t.Warning <= 0 || t.Critical > 100 || t.Warning >= t.Critical {
			return fmt.Errorf("docker.alerts.%s: expected 0 < warning < critical <= 100", name)
		}
	}
	return nil
}

// ValidateRetention checks the retention windows.
func ValidateRetention(c *Config) error {
	r := c.Retention
	if r.Metrics < time.Hour || r.Events < time.Hour || r.Deliveries < time.Hour {
		return fmt.Errorf("retention.metrics, retention.events and retention.deliveries must be at least 1h")
	}
	if r.CleanupInterval < time.Minute {
		return fmt.Errorf("retention.cleanup_interval must be at least 1m")
	}
	return nil
}

// vapidKey is the shape of a Web Push certificate public key: an
// uncompressed P-256 point in base64url.
var vapidKey = regexp.MustCompile(`^[A-Za-z0-9_-]{80,100}={0,2}$`)

// ValidateNotifications checks the private network allowlist and, when
// enabled, the Firebase project; the limits are checked with the other
// operational settings. The service account itself is parsed at startup.
func ValidateNotifications(c *Config) error {
	if _, err := c.Notifications.PrivateNetworks(); err != nil {
		return err
	}
	f := c.Notifications.Push.Firebase
	if !f.Enabled {
		return nil
	}
	const p = "notifications.push.firebase."
	switch {
	case strings.TrimSpace(f.ProjectID) == "":
		return fmt.Errorf(p + "project_id is required")
	case (strings.TrimSpace(f.Credentials) == "") == (strings.TrimSpace(f.CredentialsFile) == ""):
		return fmt.Errorf("exactly one of " + p + "credentials or " + p + "credentials_file is required")
	case strings.TrimSpace(f.Web.APIKey) == "", strings.TrimSpace(f.Web.MessagingSenderID) == "",
		strings.TrimSpace(f.Web.AppID) == "":
		return fmt.Errorf(p + "web.api_key, web.messaging_sender_id and web.app_id are required")
	case !vapidKey.MatchString(strings.TrimSpace(f.Web.VAPIDKey)):
		return fmt.Errorf(p + "web.vapid_key must be the public key of the Web Push certificate")
	}
	return nil
}

// ValidateSecurity checks that exactly one master key source is set. The
// key content itself is decoded and checked when the encryptor is built.
func ValidateSecurity(c *Config) error {
	s := c.Security
	if (s.MasterKey == "") == (s.MasterKeyFile == "") {
		return fmt.Errorf("exactly one of security.master_key or security.master_key_file is required")
	}
	return nil
}
