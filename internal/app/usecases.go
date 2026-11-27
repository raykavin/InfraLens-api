package app

import (
	"context"
	"fmt"
	"time"

	"github.com/raykavin/infra-lens/internal/config"
	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/account"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/auth"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
	"github.com/raykavin/infra-lens/internal/usecase/delivery"
	"github.com/raykavin/infra-lens/internal/usecase/keyinstall"
	"github.com/raykavin/infra-lens/internal/usecase/monitoring"
	platformuc "github.com/raykavin/infra-lens/internal/usecase/platform"
	"github.com/raykavin/infra-lens/internal/usecase/push"
	"github.com/raykavin/infra-lens/internal/usecase/query"
	"github.com/raykavin/infra-lens/internal/usecase/rule"
	"github.com/raykavin/infra-lens/internal/usecase/server"
	settingsuc "github.com/raykavin/infra-lens/internal/usecase/settings"
	"github.com/raykavin/infra-lens/internal/usecase/webhook"
)

// Time budgets that are not worth a setting.
const (
	writeTimeout     = 10 * time.Second // storing one collection
	keyOpTimeout     = 2 * time.Minute  // one whole key install/remove
	schedulerTick    = time.Second
	collectionMargin = 5 * time.Second
	loginTTL         = 10 * time.Minute // from /auth/login to the callback
	sessionCleanup   = 10 * time.Minute // removal of expired sessions and login requests
)

type usecases struct {
	auth        *auth.Service
	settings    *settingsuc.Service
	account     *account.Service
	audit       *audit.Recorder
	credentials *credential.Service
	servers     *server.Service
	keys        *keyinstall.Service
	query       *query.Service
	scheduler   *monitoring.Scheduler
	docker      *monitoring.Scheduler
	retention   *monitoring.Retention
	webhooks    *webhook.Service
	push        *push.Service
	rules       *rule.Service
	deliveries  *delivery.Service
	platform    *platformuc.Service
}

// observability is what the operations view reads besides the use cases:
// the database and runtime probe, the API traffic and the start time.
type observability struct {
	probe     port.HealthProbe
	requests  port.RequestMetrics
	startedAt time.Time
}

func schedulerStats(s *monitoring.Scheduler) func() port.SchedulerStats {
	return func() port.SchedulerStats {
		x := s.Stats()
		return port.SchedulerStats{
			Running:         x.Running,
			StartedAt:       x.StartedAt,
			LastTickAt:      x.LastTickAt,
			LastRefreshAt:   x.LastRefreshAt,
			LastRefreshErr:  x.LastRefreshErr,
			Servers:         x.Servers,
			InFlight:        x.InFlight,
			Delayed:         x.Delayed,
			Completed:       x.Completed,
			Errors:          x.Errors,
			MaxConcurrent:   x.MaxConcurrent,
			IntervalSeconds: x.IntervalSeconds,
		}
	}
}

func retentionRun(r *monitoring.Retention) func() *port.RetentionRun {
	return func() *port.RetentionRun {
		x := r.Last()
		if x == nil {
			return nil
		}
		return &port.RetentionRun{
			RanAt:  x.RanAt,
			Failed: x.Error != "",
			Removed: x.Collections + x.Incidents +
				x.Alerts + x.AuditEvents + x.ContainerSamples + x.ContainerEvents + x.Deliveries,
		}
	}
}

// newPlatform wires the operations view over the running use cases.
func newPlatform(cfg *config.Config, r *repositories, s *services, u *usecases, obs observability) *platformuc.Service {
	p := &platformuc.Service{
		Reader:      r.platform,
		Overviews:   r.overview,
		Health:      obs.probe,
		Requests:    obs.requests,
		Settings:    u.settings,
		Collector:   schedulerStats(u.scheduler),
		Docker:      schedulerStats(u.docker),
		Retention:   retentionRun(u.retention),
		Deliveries:  u.deliveries.Activity,
		KeyOps:      u.keys.Counts,
		Subscribers: s.hub.Subscribers,
		Version:     cfg.Application.Version,
		StartedAt:   obs.startedAt,
		Now:         func() time.Time { return time.Now().UTC() },
	}
	if s.idp != nil { // a nil *oidc.Provider must not give a method value
		p.SSO, p.ProviderReady = true, s.idp.Ready
	}
	return p
}

func dmThreshold(t config.Threshold) dm.Threshold {
	return dm.Threshold{
		Warning:  t.Warning,
		Critical: t.Critical,
	}
}

// operational maps the config.yml values of the settings administered in
// the UI: they are the defaults the global overrides start from.
func operational(cfg *config.Config) ds.Values {
	m, a, d, r, n := cfg.Monitoring, cfg.Alerts, cfg.Docker, cfg.Retention, cfg.Notifications
	return ds.Values{
		Monitoring: ds.Monitoring{
			CollectInterval:   m.CollectInterval,
			ConnectTimeout:    m.ConnectTimeout,
			CommandTimeout:    m.CommandTimeout,
			MaxConcurrent:     m.MaxConcurrent,
			ConfirmFailures:   m.ConfirmFailures,
			RecoverySuccesses: m.RecoverySuccesses,
		},
		Alerts: ds.Alerts{
			CPU:                dmThreshold(a.CPU),
			Memory:             dmThreshold(a.Memory),
			Swap:               dmThreshold(a.Swap),
			Disk:               dmThreshold(a.Disk),
			Inodes:             dmThreshold(a.Inodes),
			Hysteresis:         a.Hysteresis,
			MinConsecutive:     a.MinConsecutive,
			PartialCollections: a.PartialCollections,
		},
		Docker: ds.Docker{
			CollectInterval: d.CollectInterval,
			CommandTimeout:  d.CommandTimeout,
			MaxConcurrent:   d.MaxConcurrent,
			ConfirmFailures: d.ConfirmFailures,
			Alerts: ds.DockerAlerts{
				CPU:           dmThreshold(d.Alerts.CPU),
				Memory:        dmThreshold(d.Alerts.Memory),
				Restarts:      dmThreshold(d.Alerts.Restarts),
				RestartWindow: d.Alerts.RestartWindow,
				Unhealthy:     *d.Alerts.Unhealthy,
			},
		},
		Retention: ds.Retention{
			Metrics:         r.Metrics,
			Events:          r.Events,
			Deliveries:      r.Deliveries,
			CleanupInterval: r.CleanupInterval,
		},
		Notifications: ds.Notifications{
			WebhookMaxTimeout: n.WebhookMaxTimeout,
			MaxAttempts:       n.MaxAttempts,
		},
	}
}

func newUsecases(root context.Context, cfg *config.Config, r *repositories, s *services, log port.Logger,
	obs observability) (*usecases, error) {
	now := func() time.Time { return time.Now().UTC() }
	m := cfg.Monitoring
	defaults := operational(cfg)
	if err := defaults.Validate(); err != nil {
		return nil, fmt.Errorf("operational settings in the configuration file: %w", err)
	}
	rec := &audit.Recorder{
		Repo: r.audit,
		Log:  log,
		Now:  now,
	}
	creds := &credential.Service{
		Repo:     r.credentials,
		Servers:  r.servers,
		Installs: r.installs,
		Keys:     s.keys,
		Enc:      s.enc,
		Tx:       r.db,
		Audit:    rec,
		Events:   s.hub,
		Now:      now,
	}
	evaluator := dm.NewEvaluator(defaults.Alerts.MinConsecutive)
	settings := &settingsuc.Service{
		Repo:     r.settings,
		Servers:  r.servers,
		Defaults: defaults,
		Audit:    rec,
		Events:   s.hub,
		Log:      log,
		Now:      now,
		OnChange: func(snap ds.Snapshot) {
			evaluator.SetMinConsecutive(snap.Alerts.MinConsecutive)
			s.ssh.SetTimeouts(snap.Monitoring.ConnectTimeout, snap.Monitoring.CommandTimeout)
		},
	}

	recorder := &monitoring.Recorder{
		Statuses:        r.statuses,
		Collections:     r.collections,
		Incidents:       r.incidents,
		Alerts:          r.alerts,
		Tx:              r.db,
		Evaluator:       evaluator,
		Events:          s.hub,
		Settings:        settings,
		ExcludeTypes:    m.Filesystems.ExcludeTypes,
		ExcludePrefixes: m.Filesystems.ExcludeMountPrefixes,
	}
	dockerRunner := &monitoring.DockerRunner{
		Servers:      r.servers,
		Creds:        creds,
		Collector:    s.ssh,
		Now:          now,
		WriteTimeout: writeTimeout,
		Recorder: &monitoring.DockerRecorder{
			Statuses:   r.docker,
			Containers: r.containers,
			Alerts:     r.alerts,
			Tx:         r.db,
			Evaluator:  evaluator,
			Events:     s.hub,
			Settings:   settings,
		},
	}
	runner := &monitoring.Runner{
		Servers:      r.servers,
		Creds:        creds,
		Collector:    s.ssh,
		Recorder:     recorder,
		Events:       s.hub,
		Log:          log,
		Now:          now,
		WriteTimeout: writeTimeout,
	}

	o := cfg.OIDC
	mapping := access.Mapping{access.Viewer: o.RoleMapping.Viewer, access.Operator: o.RoleMapping.Operator,
		access.Admin: o.RoleMapping.Admin}
	var idp port.IdentityProvider // a nil *oidc.Provider must not become a non-nil interface
	if s.idp != nil {
		idp = s.idp
	} else {
		mapping = auth.DefaultMapping()
	}
	webhooks := &webhook.Service{
		Repo:     r.webhooks,
		Enc:      s.enc,
		Sender:   s.webhooks,
		Settings: settings,
		Policy:   s.policy,
		Audit:    rec,
		Now:      now,
	}
	pushes := &push.Service{
		Repo:   r.push,
		Enc:    s.enc,
		Sender: s.push,
		Audit:  rec,
		Now:    now,
	}
	if f := cfg.Notifications.Push.Firebase; f.Enabled {
		w := f.Web
		pushes.Web = &push.WebConfig{
			APIKey:            w.APIKey,
			AuthDomain:        w.AuthDomain,
			ProjectID:         f.ProjectID,
			MessagingSenderID: w.MessagingSenderID,
			AppID:             w.AppID,
			VAPIDKey:          w.VAPIDKey,
		}
	}
	u := &usecases{
		settings: settings,
		account: &account.Service{
			Repo: r.preferences,
			Tx:   r.db,
			Now:  now,
		},
		webhooks: webhooks,
		push:     pushes,
		rules: &rule.Service{
			Repo:     r.rules,
			Servers:  r.servers,
			Webhooks: r.webhooks,
			Users:    r.users,
			Push:     r.push,
			Mapping:  mapping,
			Audit:    rec,
			Now:      now,
		},
		deliveries: &delivery.Service{
			Repo:        r.deliveries,
			Rules:       r.rules,
			Alerts:      r.alerts,
			Containers:  r.containers,
			Webhooks:    r.webhooks,
			Users:       r.users,
			Push:        r.push,
			Preferences: r.preferences,
			Mapping:     mapping,
			Channels:    map[string]delivery.Channel{entity.ChannelWebhook: webhooks, entity.ChannelPush: pushes},
			Settings:    settings,
			Tx:          r.db,
			Events:      s.hub,
			Log:         log,
			Now:         now,
		},
		auth: &auth.Service{
			Users:    r.users,
			Sessions: r.sessions,
			Logins:   r.logins,
			IdP:      idp,
			Enc:      s.enc,
			Tx:       r.db,
			Log:      log,
			Now:      now,
			Cfg: auth.Config{
				Mapping:            mapping,
				IdleTimeout:        o.SessionIdleTimeout,
				AbsoluteTimeout:    o.SessionAbsoluteTimeout,
				RevalidateInterval: o.RevalidateInterval,
				RevalidateGrace:    o.RevalidateGrace,
				LoginTTL:           loginTTL,
			},
		},
		audit:       rec,
		credentials: creds,
		servers: &server.Service{
			Servers:     r.servers,
			Statuses:    r.statuses,
			Credentials: r.credentials,
			Incidents:   r.incidents,
			Alerts:      r.alerts,
			Collections: r.collections,
			Installs:    r.installs,
			Docker:      r.docker,
			Containers:  r.containers,
			Scanner:     s.ssh,
			SSH:         s.ssh,
			Creds:       creds,
			Evaluator:   evaluator,
			Tx:          r.db,
			Audit:       rec,
			Events:      s.hub,
			Log:         log,
			Now:         now,
			Settings:    settings,
		},
		keys: &keyinstall.Service{
			Servers:     r.servers,
			Credentials: r.credentials,
			Installs:    r.installs,
			Creds:       creds,
			SSH:         s.ssh,
			Audit:       rec,
			Events:      s.hub,
			Log:         log,
			Now:         now,
			Root:        root,
			Timeout:     keyOpTimeout,
		},
		query: &query.Service{
			Overviews:      r.overview,
			Servers:        r.servers,
			Collections:    r.collections,
			Incidents:      r.incidents,
			Alerts:         r.alerts,
			Containers:     r.containers,
			DockerStatuses: r.docker,
			Settings:       settings,
			Now:            now,
		},
		scheduler: &monitoring.Scheduler{
			Source: r.servers,
			Run:    runner.Collect,
			Cadence: func() monitoring.Cadence {
				c := settings.Current().Monitoring
				return monitoring.Cadence{
					Interval:      c.CollectInterval,
					MaxConcurrent: c.MaxConcurrent,
					Timeout:       c.ConnectTimeout + c.CommandTimeout + writeTimeout + collectionMargin,
				}
			},
			Refresh: m.RefreshInterval,
			Tick:    schedulerTick,
			Log:     log,
			Events:  s.hub,
			Now:     now,
		},
		// Docker runs in its own scheduler: its own interval and concurrency,
		// and a broken Docker never delays host collections.
		docker: &monitoring.Scheduler{
			Source: monitoring.DockerServers{Servers: r.servers},
			Run:    dockerRunner.Collect,
			Cadence: func() monitoring.Cadence {
				c := settings.Current().Docker
				return monitoring.Cadence{
					Interval:      c.CollectInterval,
					Timeout:       c.CommandTimeout,
					MaxConcurrent: c.MaxConcurrent,
				}
			},
			Refresh:   m.RefreshInterval,
			Tick:      schedulerTick,
			Heartbeat: port.EventDockerCollector,
			Log:       log,
			Events:    s.hub,
			Now:       now,
		},
		retention: &monitoring.Retention{
			Collections: r.collections,
			Incidents:   r.incidents,
			Alerts:      r.alerts,
			Audit:       r.audit,
			Containers:  r.containers,
			Deliveries:  r.deliveries,
			Settings:    settings,
			Log:         log,
			Now:         now,
		},
	}
	u.platform = newPlatform(cfg, r, s, u, obs)
	return u, nil
}
