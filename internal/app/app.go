package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/healthcheck"
	gbhttp "github.com/raykavin/gobox/httpserver"
	"gorm.io/gorm"

	api "github.com/raykavin/infra-lens/internal/adapter/inbound/http"
	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/config"
	"github.com/raykavin/infra-lens/internal/infra/health"
	"github.com/raykavin/infra-lens/internal/infra/httpserver"
	"github.com/raykavin/infra-lens/internal/port"
)

const shutdownTimeout = 15 * time.Second

// App is the wired API process: HTTP API, health server, collector
// scheduler, notification delivery and retention. Run it once per
// database: the collector is a single instance by design (two instances
// would collect every server twice and race on incidents and alerts).
type App struct {
	cfg      *config.Config
	log      port.Logger
	db       *gorm.DB
	svc      *services
	uc       *usecases
	handlers *handler.Handlers
	// requests counts the API traffic for the operations view.
	requests *api.RequestMetrics
}

// New opens the database (applying migrations) and wires every layer.
// root is cancelled on shutdown and bounds background key operations.
func New(root context.Context, cfg *config.Config, configPath string, log port.Logger) (*App, error) {
	startedAt := time.Now().UTC()
	db, err := openDatabase(root, cfg)
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("database handle: %w", err)
	}
	svc, err := newServices(cfg)
	if err != nil {
		_ = sqlDB.Close() // startup already failed; the close error adds nothing
		return nil, err
	}
	check := healthcheck.New([]healthcheck.DBEntry{{
		Name:   "postgres",
		Driver: "postgres",
		DB:     sqlDB,
	}})
	requests := api.NewRequestMetrics(func() time.Time { return time.Now().UTC() })
	uc, err := newUsecases(root, cfg, newRepositories(db), svc, log, observability{
		probe:     health.NewProbe(check, "postgres"),
		requests:  requests,
		startedAt: startedAt,
	})
	if err == nil {
		err = uc.settings.Load(root) // before the collector starts: it reads them
	}
	if err != nil {
		_ = sqlDB.Close() // startup already failed; the close error adds nothing
		return nil, err
	}
	return &App{
		cfg:      cfg,
		log:      log,
		db:       db,
		svc:      svc,
		uc:       uc,
		requests: requests,
		handlers: newHandlers(cfg, configPath, uc, svc, check, log),
	}, nil
}

// Run serves until ctx is cancelled, then stops accepting requests, lets
// running collections and key operations finish (they are cancelled by
// ctx) and closes the database.
func (a *App) Run(ctx context.Context) error {
	s := a.cfg.Server
	if pending, err := a.uc.auth.SetupRequired(ctx); err == nil && pending {
		a.log.Warn("first access pending: whoever opens the platform first creates the administrator account; " +
			"do it before exposing the platform to others")
	}
	if ip := net.ParseIP(s.Host); (ip == nil || !ip.IsLoopback()) && !a.cfg.Auth.CookieSecure {
		a.log.WithField("host", s.Host).Warn("API exposed beyond localhost with auth.cookie_secure off: session cookies, " +
			"passwords and temporary SSH credentials travel in clear text; serve it over HTTPS (reverse proxy or server.tls)")
	}

	apiCfg := httpserver.NewGin(s.ListenPort, s.TLSEnabled(), tlsPath(s, true), tlsPath(s, false), s.NoRouteRedir,
		s.WriteTimeout, s.ReadTimeout, s.IdleTimeout)
	apiCfg.Host = s.Host
	apiSrv, err := gbhttp.NewGin(apiCfg)
	if err != nil {
		return fmt.Errorf("api server: %w", err)
	}
	apiSrv.SetupRoutes(func(r *gin.Engine) {
		api.Register(r, a.handlers, api.Options{
			AllowedOrigins: a.cfg.CORS.AllowedOrigins,
			SecureCookies:  a.cfg.Auth.CookieSecure,
			SessionCookie:  a.cfg.Auth.SessionCookieName,
			Metrics:        a.requests,
			Verifier:       &api.SessionVerifier{Auth: a.uc.auth},
		})
	})

	healthCfg := gbhttp.DefaultGinConfig()
	healthCfg.Host, healthCfg.Port = s.Host, a.cfg.Application.HealthServerListenPort
	healthSrv, err := gbhttp.NewGin(healthCfg)
	if err != nil {
		return fmt.Errorf("health server: %w", err)
	}
	healthSrv.SetupRoutes(func(r *gin.Engine) { api.RegisterHealth(r, a.handlers) })

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(7)
	go func() { defer wg.Done(); a.cleanSessions(runCtx) }()
	go func() { defer wg.Done(); a.uc.scheduler.Start(runCtx) }()
	go func() { defer wg.Done(); a.uc.docker.Start(runCtx) }()
	go func() { defer wg.Done(); a.uc.retention.Start(runCtx) }()
	// Notifications never depend on a session.
	go func() { defer wg.Done(); a.uc.deliveries.Start(runCtx) }()
	go func() {
		defer wg.Done()
		errs <- httpserver.Run(runCtx, apiSrv, shutdownTimeout, a.log, "api")
		stop() // one server failing stops the whole process
	}()
	go func() {
		defer wg.Done()
		errs <- httpserver.Run(runCtx, healthSrv, shutdownTimeout, a.log, "health")
		stop()
	}()
	wg.Wait()
	a.uc.keys.Wait()
	a.svc.ssh.Close() // the collectors stopped: end the persistent SSH connections
	close(errs)

	var runErr error
	for e := range errs {
		runErr = errors.Join(runErr, e)
	}
	if sqlDB, err := a.db.DB(); err == nil {
		runErr = errors.Join(runErr, sqlDB.Close())
	}
	return runErr
}

// cleanSessions periodically removes expired and idle sessions.
func (a *App) cleanSessions(ctx context.Context) {
	t := time.NewTicker(sessionCleanup)
	defer t.Stop()
	for {
		if err := a.uc.auth.Cleanup(ctx); err != nil && ctx.Err() == nil {
			a.log.WithError(err).Warn("session cleanup failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func tlsPath(s config.HTTPServer, cert bool) string {
	if s.TLS == nil {
		return ""
	}
	if cert {
		return s.TLS.Certificate
	}
	return s.TLS.Key
}
