package config

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Application holds application-level settings such as identity,
// versioning, and observability.
type Application struct {
	// Name is the application name used for logging, telemetry,
	// and service identification.
	Name string `mapstructure:"name"`

	// Description is a short human-readable description of the application.
	Description string `mapstructure:"description"`

	// Version is the application version (e.g. semantic version or
	// build identifier).
	Version string `mapstructure:"version"`

	// LogLevel is the application log level
	// (e.g. "debug", "info", "warn", "error").
	LogLevel string `mapstructure:"log_level"`

	// HealthServerListenPort is the TCP port on which the health check
	// server listens.
	HealthServerListenPort uint16 `mapstructure:"health_server_listen_port"`
}

// TLS holds TLS certificate settings. Its presence on HTTPServer enables
// TLS; a validated non-nil TLS always carries usable paths.
type TLS struct {
	// Certificate is the path to the TLS certificate file.
	Certificate string `mapstructure:"certificate"`

	// Key is the path to the TLS private key file.
	Key string `mapstructure:"key"`
}

// HTTPServer holds HTTP server settings, including TLS, routing fallback,
// and connection timeouts.
type HTTPServer struct {
	// Host is the interface the HTTP server binds to. Defaults to
	// "127.0.0.1" so a fresh install is reachable only from the local
	// machine; set it to an internal interface (or "0.0.0.0" inside a
	// container behind a reverse proxy) to expose it on a private network.
	Host string `mapstructure:"host"`

	// ListenPort is the TCP port on which the HTTP server listens.
	ListenPort uint16 `mapstructure:"listen_port"`

	// TLS enables HTTPS when non-nil. A nil value means plain HTTP.
	// After Load, a non-nil TLS is guaranteed to have both Certificate
	// and Key set.
	TLS *TLS `mapstructure:"tls"`

	// NoRouteRedir is the URL to which unmatched routes are redirected.
	// An empty string disables redirection.
	NoRouteRedir string `mapstructure:"no_route_redir"`

	// WriteTimeout is the maximum duration before timing out writes
	// of the response.
	WriteTimeout time.Duration `mapstructure:"write_timeout"`

	// ReadTimeout is the maximum duration for reading the entire
	// request, including the body.
	ReadTimeout time.Duration `mapstructure:"read_timeout"`

	// IdleTimeout is the maximum amount of time to wait for the next
	// request when keep-alives are enabled.
	IdleTimeout time.Duration `mapstructure:"idle_timeout"`
}

// TLSEnabled reports whether the server is configured to serve over TLS.
func (s HTTPServer) TLSEnabled() bool { return s.TLS != nil }

// Configured reports whether an SSO is set up. Without one, every visitor
// is the default administrator; a partly filled section is a startup
// error instead, so a typo never opens the platform.
func (o OIDC) Configured() bool {
	return o.IssuerURL != "" || o.ClientID != "" || o.ClientSecret != "" || o.RedirectURI != ""
}

// OIDC holds OpenID Connect client settings used for token validation,
// authorization, and the server-side Authorization Code login flow (see
// internal/infra/oidc/flow.go and internal/adapter/inbound/http/handler/auth.go).
// The backend acts as a confidential client: it performs the browser
// redirect, exchanges the code for tokens itself, and hands the browser
// only HttpOnly cookies the access/refresh/ID tokens never reach
// frontend JavaScript.
//
// With issuer_url, client_id, client_secret and redirect_uri all empty no
// SSO is configured: every visitor is signed in as the built-in default
// administrator (see Configured). Any of them set requires the rest.
type OIDC struct {
	// IssuerURL is the base URL of the OIDC issuer
	// (e.g. a Keycloak realm URL).
	IssuerURL string `mapstructure:"issuer_url"`

	// ClientID is the OAuth2 client identifier registered with the issuer.
	ClientID string `mapstructure:"client_id"`

	// ClientSecret is the OAuth2 client secret. Required for confidential
	// clients, token introspection, and the login/refresh code exchange.
	ClientSecret string `mapstructure:"client_secret"`

	// DisableIntrospection indicates whether remote token introspection
	// should be skipped, falling back to local JWT validation only.
	DisableIntrospection bool `mapstructure:"disable_introspection"`

	// RedirectURI is this backend's own OAuth2 callback URL, registered as
	// a "Valid Redirect URI" on the issuer's client (e.g.
	// https://api.example.com/api/v1/auth/callback). The browser is sent
	// here directly by the issuer; it is never the frontend's URL.
	RedirectURI string `mapstructure:"redirect_uri"`

	// Scopes are the OIDC scopes requested during login. Defaults to
	// {"openid", "profile", "email"} when empty.
	Scopes []string `mapstructure:"scopes"`

	// PostLoginRedirectURI is the frontend URL the browser lands on after
	// a successful login callback when no (or an invalid) redirect_uri was
	// supplied to /api/v1/auth/login.
	PostLoginRedirectURI string `mapstructure:"post_login_redirect_uri"`

	// PostLogoutRedirectURI is the frontend URL the issuer sends the
	// browser back to after ending the SSO session on logout.
	PostLogoutRedirectURI string `mapstructure:"post_logout_redirect_uri"`

	// CookieDomain is the Domain attribute set on auth cookies. Empty
	// leaves it unset (host-only cookie).
	CookieDomain string `mapstructure:"cookie_domain"`

	// CookiePath is the Path attribute set on every auth cookie (access,
	// refresh, ID, CSRF, and the short-lived login-flow cookies). Defaults
	// to "/" when empty. A single shared path keeps cookie scoping correct
	// regardless of any reverse-proxy path prefix in front of this API
	// (see cmd/api/main.go's @BasePath) narrower per-purpose paths would
	// need to account for that prefix, which this backend cannot see.
	CookiePath string `mapstructure:"cookie_path"`

	// CookieSecure sets the Secure attribute on auth cookies. Should be
	// true everywhere except plain-HTTP local development.
	CookieSecure bool `mapstructure:"cookie_secure"`

	// CookieSameSite sets the SameSite attribute on auth cookies: "lax"
	// (default), "strict", or "none". Lax is required for the state/verifier
	// cookies to survive the issuer's cross-site redirect back to
	// /api/v1/auth/callback.
	CookieSameSite string `mapstructure:"cookie_same_site"`

	// SessionCookieName is the HttpOnly cookie holding the opaque session token.
	SessionCookieName string `mapstructure:"session_cookie_name"`

	// RolesClaim is the dot path of the roles in the ID token, e.g.
	// "realm_access.roles", "resource_access.{client_id}.roles", "roles" or "groups".
	RolesClaim string `mapstructure:"roles_claim"`

	// RoleMapping lists, per platform profile, the SSO roles that grant it.
	// A user without any listed role is denied (see MANUAL, "Access").
	RoleMapping RoleMapping `mapstructure:"role_mapping"`

	// SessionIdleTimeout ends a session without requests; SessionAbsoluteTimeout caps its life.
	SessionIdleTimeout     time.Duration `mapstructure:"session_idle_timeout"`
	SessionAbsoluteTimeout time.Duration `mapstructure:"session_absolute_timeout"`

	// RevalidateInterval is how often roles and account status are checked
	// with the provider; RevalidateGrace is how long a session survives a
	// provider outage beyond that.
	RevalidateInterval time.Duration `mapstructure:"revalidate_interval"`
	RevalidateGrace    time.Duration `mapstructure:"revalidate_grace"`
}

// RoleMapping assigns SSO roles to the built-in profiles.
type RoleMapping struct {
	Viewer   []string `mapstructure:"viewer"`
	Operator []string `mapstructure:"operator"`
	Admin    []string `mapstructure:"admin"`
}

// DatabaseSettings holds a single database connection's settings.
type DatabaseSettings struct {
	// DSN is the database connection string.
	DSN string `mapstructure:"dsn"`

	// LogLevel is the database driver's log level.
	LogLevel string `mapstructure:"log_level"`

	// Dialector is the GORM dialector name. This application requires
	// "postgres" (its migrations and time-series queries are PostgreSQL SQL).
	Dialector string `mapstructure:"dialector"`

	// MigrationsPath is the directory holding the versioned SQL migrations
	// applied at startup. Defaults to "migrations" (relative to the working
	// directory).
	MigrationsPath string `mapstructure:"migrations_path"`
}

// Databases groups the application's database connections.
type Databases struct {
	// Local is the configuration for the application's own database.
	Local DatabaseSettings `mapstructure:"local"`
}

// CORS holds the settings for the CORS middleware (see
// internal/adapter/inbound/http/middleware/cors.go). Required once cookie
// based auth is in use since Access-Control-Allow-Origin: * is incompatible
// with credentialed requests browsers reject it outright, so origins must
// be enumerated explicitly.
type CORS struct {
	// AllowedOrigins lists the exact origins (scheme + host + port) allowed
	// to make credentialed requests to this API. An origin not in this list
	// receives no CORS headers, so the browser blocks the response.
	AllowedOrigins []string `mapstructure:"allowed_origins"`
}

// Threshold holds the warning and critical levels of a percentage metric.
type Threshold struct {
	// Warning is the percentage at or above which a warning alert opens.
	Warning float64 `mapstructure:"warning"`

	// Critical is the percentage at or above which a critical alert opens.
	Critical float64 `mapstructure:"critical"`
}

// FilesystemFilter selects which filesystems are stored and alerted on.
type FilesystemFilter struct {
	// ExcludeTypes lists filesystem types ignored by the collector
	// (e.g. tmpfs, overlay, squashfs).
	ExcludeTypes []string `mapstructure:"exclude_types"`

	// ExcludeMountPrefixes lists mount point prefixes ignored by the
	// collector (e.g. /proc, /sys, /run).
	ExcludeMountPrefixes []string `mapstructure:"exclude_mount_prefixes"`
}

// Monitoring holds the collector and availability settings.
type Monitoring struct {
	// CollectInterval is the time between two collections of one server.
	CollectInterval time.Duration `mapstructure:"collect_interval"`

	// ConnectTimeout bounds the TCP connection and SSH handshake.
	ConnectTimeout time.Duration `mapstructure:"connect_timeout"`

	// CommandTimeout bounds the remote collection command, after the
	// connection is established.
	CommandTimeout time.Duration `mapstructure:"command_timeout"`

	// MaxConcurrent is the global limit of simultaneous collections.
	MaxConcurrent int `mapstructure:"max_concurrent"`

	// RefreshInterval is how often the scheduler re-reads the server list
	// from the database, picking up new, changed, disabled and archived
	// servers without a restart.
	RefreshInterval time.Duration `mapstructure:"refresh_interval"`

	// ConfirmFailures is the number of consecutive failed collections that
	// confirms an unavailability and opens an incident.
	ConfirmFailures int `mapstructure:"confirm_failures"`

	// RecoverySuccesses is the number of consecutive successful collections
	// that resolves an open incident.
	RecoverySuccesses int `mapstructure:"recovery_successes"`

	// Filesystems filters virtual and temporary filesystems.
	Filesystems FilesystemFilter `mapstructure:"filesystems"`
}

// Alerts holds the resource thresholds and the anti-flapping settings.
type Alerts struct {
	CPU    Threshold `mapstructure:"cpu"`
	Memory Threshold `mapstructure:"memory"`
	Swap   Threshold `mapstructure:"swap"`
	Disk   Threshold `mapstructure:"disk"`
	Inodes Threshold `mapstructure:"inodes"`

	// Hysteresis is the number of percentage points a value must drop
	// below a threshold before its alert is lowered or resolved.
	Hysteresis float64 `mapstructure:"hysteresis"`

	// MinConsecutive is the number of consecutive samples a new severity
	// must hold before an alert opens, changes severity or resolves.
	MinConsecutive int `mapstructure:"min_consecutive"`

	// PartialCollections is the number of consecutive partial collections
	// that opens a "collection failure" warning.
	PartialCollections int `mapstructure:"partial_collections"`
}

// DockerAlerts holds the container alert thresholds.
type DockerAlerts struct {
	// CPU is relative to the container capacity: its explicit CPU limit,
	// or the host CPUs when it has none (percent, 0-100).
	CPU Threshold `mapstructure:"cpu"`

	// Memory is relative to the explicit memory limit (percent); containers
	// without a limit never raise it.
	Memory Threshold `mapstructure:"memory"`

	// Restarts is the number of restarts within RestartWindow.
	Restarts Threshold `mapstructure:"restarts"`

	// RestartWindow is the sliding window that counts restarts.
	RestartWindow time.Duration `mapstructure:"restart_window"`

	// Unhealthy says whether a container whose health check reports
	// unhealthy raises an alert (default true). Each container may decide
	// otherwise in its preferences.
	Unhealthy *bool `mapstructure:"unhealthy"`
}

// Docker holds the container monitoring settings. Docker is reached over
// the server's SSH access; nothing is installed or exposed remotely.
type Docker struct {
	// CollectInterval is the time between two Docker collections of one
	// server; 0 means monitoring.collect_interval.
	CollectInterval time.Duration `mapstructure:"collect_interval"`

	// CommandTimeout bounds one whole Docker collection (connection,
	// inventory and stats).
	CommandTimeout time.Duration `mapstructure:"command_timeout"`

	// MaxConcurrent is the global limit of simultaneous Docker collections,
	// independent of the host collections.
	MaxConcurrent int `mapstructure:"max_concurrent"`

	// ConfirmFailures is the number of consecutive Docker failures (host
	// reachable) that raises the "Docker collection" alert.
	ConfirmFailures int `mapstructure:"confirm_failures"`

	// Alerts holds the container thresholds.
	Alerts DockerAlerts `mapstructure:"alerts"`
}

// Retention holds how long history is kept and how often it is pruned.
type Retention struct {
	// Metrics is how long collections and filesystem samples are kept.
	Metrics time.Duration `mapstructure:"metrics"`

	// Events is how long resolved incidents, resolved alerts and audit
	// events are kept. Open incidents and alerts are never deleted.
	Events time.Duration `mapstructure:"events"`

	// Deliveries is how long finished notification deliveries and their
	// attempts are kept. Deliveries still pending are never deleted.
	Deliveries time.Duration `mapstructure:"deliveries"`

	// CleanupInterval is the time between two retention runs.
	CleanupInterval time.Duration `mapstructure:"cleanup_interval"`
}

// Notifications holds the delivery limits and the network policy of
// webhooks and push.
type Notifications struct {
	// WebhookMaxTimeout is the longest timeout a webhook may use (1s to 1m;
	// the UI can override it).
	WebhookMaxTimeout time.Duration `mapstructure:"webhook_max_timeout"`

	// MaxAttempts is the most delivery attempts a webhook may use (1 to 20;
	// the UI can override it).
	MaxAttempts int `mapstructure:"max_attempts"`

	// AllowedPrivateNetworks lists, in CIDR notation, the private, loopback
	// or link-local networks that webhooks may reach. Empty means public
	// addresses only. Push goes to Firebase only.
	AllowedPrivateNetworks []string `mapstructure:"allowed_private_networks"`

	// Push holds the push notification settings (Firebase).
	Push Push `mapstructure:"push"`
}

// PrivateNetworks parses AllowedPrivateNetworks.
func (n Notifications) PrivateNetworks() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(n.AllowedPrivateNetworks))
	for _, s := range n.AllowedPrivateNetworks {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("notifications.allowed_private_networks: %q is not a CIDR network", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Push holds the push notification settings: Firebase Cloud Messaging.
type Push struct {
	Firebase Firebase `mapstructure:"firebase"`
}

// Firebase is the Firebase project push notifications go through. Not
// enabled, users can't enable push and push deliveries fail.
type Firebase struct {
	Enabled bool `mapstructure:"enabled"`
	// ProjectID is the Firebase project (the service account's).
	ProjectID string `mapstructure:"project_id"`
	// Credentials is the service account JSON key, normally injected as
	// "${INFRALENS_FIREBASE_CREDENTIALS}"; CredentialsFile is the path of
	// the key file (e.g. a mounted secret). Exactly one when enabled; never
	// in the repository.
	Credentials     string `mapstructure:"credentials"`
	CredentialsFile string `mapstructure:"credentials_file"`
	// Web is the Firebase web app browsers obtain their tokens with: public
	// values, served to the signed-in browsers.
	Web FirebaseWeb `mapstructure:"web"`
}

// FirebaseWeb is the public configuration of a Firebase web app.
type FirebaseWeb struct {
	APIKey            string `mapstructure:"api_key"`
	AuthDomain        string `mapstructure:"auth_domain"` // optional
	MessagingSenderID string `mapstructure:"messaging_sender_id"`
	AppID             string `mapstructure:"app_id"`
	// VAPIDKey is the public key of the project's Web Push certificate
	// (Project settings > Cloud Messaging).
	VAPIDKey string `mapstructure:"vapid_key"`
}

// Security holds the reference to the master key that encrypts private
// keys at rest. Exactly one of MasterKey or MasterKeyFile must be set; the
// key itself never lives in this file or in the database.
type Security struct {
	// MasterKey is the base64-encoded 32-byte key, normally injected as
	// "${INFRALENS_MASTER_KEY}" (expanded from the environment at load time).
	MasterKey string `mapstructure:"master_key"`

	// MasterKeyFile is the path of a file (e.g. a Docker secret) holding the
	// base64-encoded 32-byte key.
	MasterKeyFile string `mapstructure:"master_key_file"`
}

// Config is the root application configuration, aggregating all
// configuration sections. It is populated by Load and must not be
// mutated afterwards.
type Config struct {
	// Application contains application-level settings.
	Application Application `mapstructure:"application"`

	// Server contains HTTP server settings.
	Server HTTPServer `mapstructure:"server"`

	// OIDC contains OpenID Connect settings.
	OIDC OIDC `mapstructure:"oidc"`

	// Databases contains the database connections settings.
	Databases Databases `mapstructure:"databases"`

	// CORS contains the cross-origin settings for the HTTP API.
	CORS CORS `mapstructure:"cors"`

	// Monitoring contains the collector and availability settings.
	Monitoring Monitoring `mapstructure:"monitoring"`

	// Alerts contains the alert thresholds.
	Alerts Alerts `mapstructure:"alerts"`

	// Docker contains the container monitoring settings.
	Docker Docker `mapstructure:"docker"`

	// Retention contains the history retention settings.
	Retention Retention `mapstructure:"retention"`

	// Notifications contains the webhook and push settings.
	Notifications Notifications `mapstructure:"notifications"`

	// Security contains the master key reference.
	Security Security `mapstructure:"security"`
}
