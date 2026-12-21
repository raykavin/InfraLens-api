package http

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/middlewares"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/access"
)

// Options configures the cross-cutting middleware.
type Options struct {
	// AllowedOrigins are the browser origins allowed to call the API.
	AllowedOrigins []string
	// SecureCookies marks the CSRF cookie Secure (when served over HTTPS).
	SecureCookies bool
	// Verifier resolves sessions and checks permissions.
	Verifier *SessionVerifier
	// SessionCookie is the name of the session cookie.
	SessionCookie string
	// Metrics, when set, counts every /api/v1 request (the operations view).
	Metrics *RequestMetrics
}

// RegisterHealth mounts the health check, served on its own port.
func RegisterHealth(r *gin.Engine, h *handler.Handlers) {
	r.GET("/healthz", h.Health)
}

// Register mounts the /api/v1 routes on r.
func Register(r *gin.Engine, h *handler.Handlers, opts Options) {
	handler.RegisterValidation()

	// Engine-level so preflight (OPTIONS) requests, which match no route,
	// are answered too.
	r.Use(middlewares.CORSWithOptions(middlewares.CORSOptions{
		AllowedOrigins:   opts.AllowedOrigins,
		AllowCredentials: true,
	}))

	chain := []gin.HandlerFunc{securityHeaders, issueCSRFCookie(opts.SecureCookies), middlewares.CSRF()}
	if opts.Metrics != nil {
		// First, so rejected requests (CSRF, 401, 403) are counted too.
		chain = append([]gin.HandlerFunc{opts.Metrics.Middleware()}, chain...)
	}
	api := r.Group("/api/v1", chain...)
	// Sign-in and the first access: public, CSRF protected (the SPA gets the
	// token cookie from any earlier request), rate limited per address on
	// top of the per-account lock.
	guessing := middlewares.RateLimitByIP(middlewares.RateLimitOptions{RequestsPerMinute: 10, Burst: 10})
	api.POST("/auth/login", guessing, h.Login)
	api.GET("/auth/setup", h.SetupStatus)
	api.POST("/auth/setup", guessing, h.Setup)
	api.POST("/auth/logout", h.Logout)

	v := opts.Verifier
	authed := api.Group("",
		middlewares.AuthorizationWithOptions(v,
			middlewares.AuthorizationOptions{SessionCookieName: opts.SessionCookie},
		),
		v.WithPrincipal(opts.SessionCookie),
	)
	need := func(p access.Permission) gin.HandlerFunc { return middlewares.RequireRole(v, string(p)) }

	authed.GET("/auth/session", h.Session)
	authed.POST("/account/password", need(access.AccountSelf), h.ChangePassword)
	authed.GET("/account/preferences", need(access.AccountSelf), h.GetPreferences)
	authed.PATCH("/account/preferences", need(access.AccountSelf), h.UpdatePreferences)
	authed.GET("/account/push", need(access.AccountSelf), h.GetPush)
	authed.POST("/account/push/subscriptions", need(access.AccountSelf), h.SubscribePush)
	authed.DELETE("/account/push/subscriptions/:id", need(access.AccountSelf), h.UnsubscribePush)
	authed.POST("/account/push/subscriptions/:id/test", need(access.AccountSelf), h.TestPush)
	authed.GET("/access", need(access.AccessRead), h.GetAccess)

	authed.GET("/overview", need(access.MonitoringRead), h.Overview)
	authed.GET("/system", need(access.SystemRead), h.System)
	authed.GET("/platform/status", need(access.PlatformRead), h.PlatformStatus)
	authed.GET("/settings", need(access.SettingsRead), h.GetSettings)
	authed.PUT("/settings", need(access.SettingsWrite), h.UpdateSettings)
	authed.GET("/events", need(access.MonitoringRead), h.Events)

	authed.POST("/servers/search", need(access.ServersRead), h.SearchServers)
	authed.GET("/servers/tags", need(access.ServersRead), h.ServerTags)
	authed.GET("/servers/trends", need(access.ServersRead), h.ServerTrends)
	authed.POST("/servers", need(access.ServersWrite), h.CreateServer)
	authed.GET("/servers/:id", need(access.ServersRead), h.GetServer)
	authed.PATCH("/servers/:id", need(access.ServersWrite), h.UpdateServer)
	authed.PATCH("/servers/:id/monitoring", need(access.ServersWrite), h.SetMonitoring)
	authed.PATCH("/servers/:id/archive", need(access.ServersWrite), h.SetArchived)
	authed.POST("/servers/:id/host-key/scan", need(access.ServersWrite), h.ScanHostKey)
	authed.POST("/servers/:id/host-key/trust", need(access.ServersWrite), h.TrustHostKey)
	authed.POST("/servers/:id/test-connection", need(access.ServersWrite), h.TestConnection)
	authed.GET("/servers/:id/history", need(access.ServersRead), h.ServerHistory)
	authed.GET("/servers/:id/settings", need(access.ServersRead), h.GetServerSettings)
	authed.PUT("/servers/:id/settings", need(access.ServersWrite), h.UpdateServerSettings)
	authed.GET("/servers/:id/docker", need(access.ContainersRead), h.ServerDocker)
	authed.PATCH("/servers/:id/docker", need(access.ContainersWrite), h.SetServerDocker)

	authed.POST("/containers/search", need(access.ContainersRead), h.SearchContainers)
	authed.POST("/containers/trends", need(access.ContainersRead), h.ContainerTrends)
	authed.GET("/containers/:id", need(access.ContainersRead), h.GetContainer)
	authed.GET("/containers/:id/history", need(access.ContainersRead), h.ContainerHistory)
	authed.PATCH("/containers/:id/policy", need(access.ContainersWrite), h.SetContainerPolicy)

	authed.POST("/credentials/search", need(access.CredentialsRead), h.SearchCredentials)
	authed.POST("/credentials/generate", need(access.CredentialsWrite), h.GenerateCredentials)
	authed.POST("/credentials/import", need(access.CredentialsWrite), h.ImportCredential)
	authed.GET("/credentials/:id", need(access.CredentialsRead), h.GetCredential)
	authed.PATCH("/credentials/:id", need(access.CredentialsWrite), h.UpdateCredential)
	authed.PATCH("/credentials/:id/status", need(access.CredentialsWrite), h.SetCredentialStatus)
	authed.DELETE("/credentials/:id", need(access.CredentialsWrite), h.DeleteCredential)
	authed.GET("/credentials/:id/public-key", need(access.CredentialsRead), h.DownloadPublicKey)
	authed.POST("/credentials/:id/rotate", need(access.CredentialsWrite), h.RotateCredential)

	authed.POST("/webhooks/search", need(access.NotificationsRead), h.SearchWebhooks)
	authed.GET("/webhooks/policy", need(access.NotificationsRead), h.WebhookPolicy)
	authed.POST("/webhooks", need(access.NotificationsWrite), h.CreateWebhook)
	authed.GET("/webhooks/:id", need(access.NotificationsRead), h.GetWebhook)
	authed.PATCH("/webhooks/:id", need(access.NotificationsWrite), h.UpdateWebhook)
	authed.DELETE("/webhooks/:id", need(access.NotificationsWrite), h.DeleteWebhook)
	authed.POST("/webhooks/:id/test", need(access.NotificationsWrite), h.TestWebhook)

	authed.POST("/notification-rules/search", need(access.NotificationsRead), h.SearchRules)
	authed.GET("/notification-rules/recipients", need(access.UsersRead), h.RuleRecipients)

	authed.GET("/users", need(access.UsersRead), h.ListUsers)
	authed.POST("/users", need(access.UsersWrite), h.CreateUser)
	authed.PATCH("/users/:id", need(access.UsersWrite), h.UpdateUser)
	authed.POST("/users/:id/password", need(access.UsersWrite), h.ResetUserPassword)
	authed.POST("/notification-rules", need(access.NotificationsWrite), h.CreateRule)
	authed.GET("/notification-rules/:id", need(access.NotificationsRead), h.GetRule)
	authed.PATCH("/notification-rules/:id", need(access.NotificationsWrite), h.UpdateRule)
	authed.DELETE("/notification-rules/:id", need(access.NotificationsWrite), h.DeleteRule)
	authed.POST("/notification-deliveries/search", need(access.NotificationsRead), h.SearchDeliveries)
	authed.GET("/notification-deliveries/:id", need(access.NotificationsRead), h.GetDelivery)

	authed.POST("/key-operations/install", need(access.KeysInstall), h.InstallKey)
	authed.POST("/key-operations/install-bulk", need(access.KeysInstall), h.InstallKeysBulk)
	authed.POST("/key-operations/remove", need(access.KeysInstall), h.RemoveKey)
	authed.GET("/key-operations/:id", need(access.KeysInstall), h.GetKeyOperation)

	authed.POST("/alerts/search", need(access.AlertsRead), h.SearchAlerts)
	authed.GET("/alerts/:id", need(access.AlertsRead), h.GetAlert)
	authed.POST("/incidents/search", need(access.IncidentsRead), h.SearchIncidents)
	authed.GET("/incidents/:id", need(access.IncidentsRead), h.GetIncident)
	authed.POST("/audit/search", need(access.AuditRead), h.SearchAudit)
}

func securityHeaders(c *gin.Context) {
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "no-store")
	c.Next()
}

// issueCSRFCookie gives the browser the token it must echo in X-CSRF-Token.
// The cookie is readable by the SPA (not HttpOnly) and SameSite=Strict.
func issueCSRFCookie(secure bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		if v, err := c.Cookie(middlewares.CSRFCookie); err != nil || v == "" {
			b := make([]byte, 32)
			_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
			token := base64.RawURLEncoding.EncodeToString(b)
			http.SetCookie(c.Writer, &http.Cookie{
				Name:     middlewares.CSRFCookie,
				Value:    token,
				Path:     "/",
				Secure:   secure,
				SameSite: http.SameSiteStrictMode,
			})
		}
		c.Next()
	}
}
