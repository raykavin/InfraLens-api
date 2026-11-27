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
	if !a.cfg.OIDC.Configured() {
		a.log.Warn("no SSO configured (oidc section empty): every visitor is signed in as the default administrator; " +
			"configure oidc before giving others access")
	}
	if ip := net.ParseIP(s.Host); (ip == nil || !ip.IsLoopback()) && !a.cfg.OIDC.CookieSecure {
		a.log.WithField("host", s.Host).Warn("API exposed beyond localhost with oidc.cookie_secure off: session cookies and " +
			"temporary SSH credentials travel in clear text; serve it over HTTPS (reverse proxy or server.tls)")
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
			SecureCookies:  a.cfg.OIDC.CookieSecure,
			SessionCookie:  a.cfg.OIDC.SessionCookieName,
			Metrics:        a.requests,
			Verifier: &api.SessionVerifier{
				Auth:     a.uc.auth,
				Mapping:  a.uc.auth.Cfg.Mapping,
				ClientID: a.cfg.OIDC.ClientID,
			},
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
	// Notifications never depend on a session or on the SSO being reachable.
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

// cleanSessions reports an unreachable SSO early (logins wait for it; the
// collector does not) and periodically removes expired sessions.
func (a *App) cleanSessions(ctx context.Context) {
	if a.svc.idp != nil { // nil without SSO
		if err := a.svc.idp.Discover(ctx); err != nil && ctx.Err() == nil {
			a.log.WithError(err).Warn("SSO provider unreachable: logins fail until it answers; monitoring continues")
		}
	}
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
