package app

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/raykavin/gobox/healthcheck"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/config"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/monitoring"
)

const (
	sseKeepalive = 20 * time.Second
	// The collector is unhealthy when its loop has not ticked for this long.
	collectorStall = 30 * time.Second
)

type threshold struct {
	Warning  float64 `json:"warning"`
	Critical float64 `json:"critical"`
}

// systemInfo is the read-only operational view shown in "Configurações".
// It never includes secrets (DSN, master key).
type systemInfo struct {
	Application struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"application"`
	ConfigFile      string `json:"config_file"`
	RestartRequired string `json:"restart_required"`
	Exposure        struct {
		Host           string   `json:"host"`
		Port           uint16   `json:"port"`
		TLS            bool     `json:"tls"`
		AllowedOrigins []string `json:"allowed_origins"`
		Authentication string   `json:"authentication"`
	} `json:"exposure"`
	Monitoring struct {
		CollectIntervalSeconds float64  `json:"collect_interval_seconds"`
		ConnectTimeoutSeconds  float64  `json:"connect_timeout_seconds"`
		CommandTimeoutSeconds  float64  `json:"command_timeout_seconds"`
		RefreshIntervalSeconds float64  `json:"refresh_interval_seconds"`
		MaxConcurrent          int      `json:"max_concurrent"`
		ConfirmFailures        int      `json:"confirm_failures"`
		RecoverySuccesses      int      `json:"recovery_successes"`
		ExcludedFSTypes        []string `json:"excluded_fs_types"`
		ExcludedMountPrefixes  []string `json:"excluded_mount_prefixes"`
		DefaultSSHPort         int      `json:"default_ssh_port"`
	} `json:"monitoring"`
	Alerts struct {
		Thresholds         map[string]threshold `json:"thresholds"`
		Hysteresis         float64              `json:"hysteresis"`
		MinConsecutive     int                  `json:"min_consecutive"`
		PartialCollections int                  `json:"partial_collections"`
	} `json:"alerts"`
	Retention struct {
		MetricsSeconds         float64                     `json:"metrics_seconds"`
		EventsSeconds          float64                     `json:"events_seconds"`
		DeliveriesSeconds      float64                     `json:"deliveries_seconds"`
		CleanupIntervalSeconds float64                     `json:"cleanup_interval_seconds"`
		LastRun                *monitoring.RetentionReport `json:"last_run"`
	} `json:"retention"`
	Security struct {
		MasterKeySource string `json:"master_key_source"`
		MasterKeyFile   string `json:"master_key_file,omitempty"`
	} `json:"security"`
	Docker struct {
		CollectIntervalSeconds float64              `json:"collect_interval_seconds"`
		CommandTimeoutSeconds  float64              `json:"command_timeout_seconds"`
		MaxConcurrent          int                  `json:"max_concurrent"`
		ConfirmFailures        int                  `json:"confirm_failures"`
		Thresholds             map[string]threshold `json:"thresholds"`
		RestartWindowSeconds   float64              `json:"restart_window_seconds"`
		UnhealthyAlerts        bool                 `json:"unhealthy_alerts"`
		Collector              monitoring.Stats     `json:"collector"`
	} `json:"docker"`
	Collector        monitoring.Stats `json:"collector"`
	EventSubscribers int              `json:"event_subscribers"`
}

func newSystemInfo(cfg *config.Config, configPath string, u *usecases, s *services) func(context.Context) any {
	return func(context.Context) any {
		var i systemInfo
		i.Application.Name, i.Application.Version = cfg.Application.Name, cfg.Application.Version
		i.ConfigFile = configPath
		i.RestartRequired = "Startup settings (database, SSO, cookies, encryption, API exposure, refresh interval, filesystem filters) " +
			"are read from the configuration file: edit it (or the referenced environment variables/secrets) and restart the API. " +
			"Operational settings (collection, timeouts, thresholds, incidents, retention) apply at once from the settings page."
		v := u.settings.Current().Values // operational values in effect (config.yml + overrides)
		e := &i.Exposure
		e.Host, e.Port, e.TLS = cfg.Server.Host, cfg.Server.ListenPort, cfg.Server.TLSEnabled()
		e.AllowedOrigins = cfg.CORS.AllowedOrigins
		e.Authentication = "SSO (OIDC) " + cfg.OIDC.IssuerURL + ": server-side sessions, permissions from SSO roles"
		m := &i.Monitoring
		c, vm := cfg.Monitoring, v.Monitoring
		m.CollectIntervalSeconds, m.ConnectTimeoutSeconds = vm.CollectInterval.Seconds(), vm.ConnectTimeout.Seconds()
		m.CommandTimeoutSeconds, m.RefreshIntervalSeconds = vm.CommandTimeout.Seconds(), c.RefreshInterval.Seconds()
		m.MaxConcurrent, m.ConfirmFailures, m.RecoverySuccesses = vm.MaxConcurrent, vm.ConfirmFailures, vm.RecoverySuccesses
		m.ExcludedFSTypes, m.ExcludedMountPrefixes = c.Filesystems.ExcludeTypes, c.Filesystems.ExcludeMountPrefixes
		m.DefaultSSHPort = entity.DefaultSSHPort
		a := v.Alerts
		i.Alerts.Thresholds = map[string]threshold{
			"cpu": threshold(a.CPU), "memory": threshold(a.Memory), "swap": threshold(a.Swap),
			"disk": threshold(a.Disk), "inodes": threshold(a.Inodes),
		}
		i.Alerts.Hysteresis, i.Alerts.MinConsecutive, i.Alerts.PartialCollections = a.Hysteresis, a.MinConsecutive, a.PartialCollections
		r := v.Retention
		i.Retention.MetricsSeconds, i.Retention.EventsSeconds = r.Metrics.Seconds(), r.Events.Seconds()
		i.Retention.DeliveriesSeconds = r.Deliveries.Seconds()
		i.Retention.CleanupIntervalSeconds, i.Retention.LastRun = r.CleanupInterval.Seconds(), u.retention.Last()
		i.Security.MasterKeySource = "inline value or environment variable"
		if cfg.Security.MasterKeyFile != "" {
			i.Security.MasterKeySource, i.Security.MasterKeyFile = "secret file", cfg.Security.MasterKeyFile
		}
		d := v.Docker
		i.Docker.CollectIntervalSeconds, i.Docker.CommandTimeoutSeconds = d.CollectInterval.Seconds(), d.CommandTimeout.Seconds()
		i.Docker.MaxConcurrent, i.Docker.ConfirmFailures = d.MaxConcurrent, d.ConfirmFailures
		i.Docker.Thresholds = map[string]threshold{"cpu": threshold(d.Alerts.CPU), "memory": threshold(d.Alerts.Memory),
			"restarts": threshold(d.Alerts.Restarts)}
		i.Docker.RestartWindowSeconds, i.Docker.Collector = d.Alerts.RestartWindow.Seconds(), u.docker.Stats()
		i.Docker.UnhealthyAlerts = d.Alerts.Unhealthy
		i.Collector = u.scheduler.Stats()
		i.EventSubscribers = s.hub.Subscribers()
		return i
	}
}

type healthReport struct {
	Status    string               `json:"status"`
	Database  healthcheck.DBReport `json:"database"`
	Collector monitoring.Stats     `json:"collector"`
}

func newHealthCheck(check *healthcheck.Check, sched *monitoring.Scheduler) func(context.Context) (any, bool) {
	return func(ctx context.Context) (any, bool) {
		db, err := check.CheckDB(ctx, "postgres")
		st := sched.Stats()
		healthy := err == nil && db.Status == "healthy" && st.Running &&
			st.LastTickAt != nil && time.Since(*st.LastTickAt) < collectorStall
		rep := healthReport{
			Status:    "up",
			Database:  db,
			Collector: st,
		}
		if !healthy {
			rep.Status = "down"
		}
		return rep, healthy
	}
}

func newHandlers(cfg *config.Config, configPath string, u *usecases, s *services, check *healthcheck.Check, log port.Logger) *handler.Handlers {
	return &handler.Handlers{
		Servers:     u.servers,
		Credentials: u.credentials,
		Keys:        u.keys,
		Query:       u.query,
		Audit:       u.audit,
		Hub:         s.hub,
		SystemInfo:  newSystemInfo(cfg, configPath, u, s),
		HealthCheck: newHealthCheck(check, u.scheduler),
		Platform:    u.platform,
		Log:         log,
		Now:         func() time.Time { return time.Now().UTC() },
		Settings:    u.settings,
		Account:     u.account,
		Webhooks:    u.webhooks,
		Push:        u.push,
		Keepalive:   sseKeepalive,
		Rules:       u.rules,
		Deliveries:  u.deliveries,
		Auth:        u.auth,
		Access: handler.AccessInfo{
			Issuer:     cfg.OIDC.IssuerURL,
			RolesClaim: cfg.OIDC.RolesClaim,
		},
		Cookies: handler.SessionCookies{
			Name:     cfg.OIDC.SessionCookieName,
			Domain:   cfg.OIDC.CookieDomain,
			Path:     cfg.OIDC.CookiePath,
			Secure:   cfg.OIDC.CookieSecure,
			SameSite: sameSite(cfg.OIDC.CookieSameSite),
			AppURL:   cfg.OIDC.PostLoginRedirectURI,
			MaxLogin: loginTTL,
		},
	}
}

// sameSite maps the validated cookie_same_site setting (lax, strict, none).
func sameSite(v string) http.SameSite {
	switch strings.ToLower(v) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}
