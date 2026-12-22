package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func examplePath(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "../../configs/api.example.yml")
}

func TestLoad_ExampleIsValidWithEnvReferences(t *testing.T) {
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://u:p@db:5432/x?sslmode=disable")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	cfg, err := Load(Options{
		Path:     examplePath(t),
		Defaults: ApplyDefaults,
		Validate: ValidateAPI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Databases.Local.DSN != "postgres://u:p@db:5432/x?sslmode=disable" || cfg.Security.MasterKey != "placeholder" {
		t.Fatal("environment references not expanded")
	}
	if cfg.Server.Host != "127.0.0.1" || cfg.Monitoring.CollectInterval != time.Minute || cfg.Alerts.Disk.Critical != 90 ||
		cfg.Retention.Metrics != 720*time.Hour || cfg.Application.HealthServerListenPort != 3001 ||
		cfg.Docker.CollectInterval != time.Minute || cfg.Docker.Alerts.Restarts.Warning != 3 ||
		cfg.Auth.SessionIdleTimeout != 8*time.Hour || cfg.Auth.MaxFailedLogins != 5 || cfg.Auth.LockoutDuration != 15*time.Minute ||
		cfg.Auth.SessionCookieName != "il_session" || cfg.Notifications.MaxAttempts != 5 ||
		cfg.Notifications.Push.Firebase.Enabled || !*cfg.Docker.Alerts.Unhealthy {
		t.Fatalf("unexpected values: %+v", cfg)
	}
}

// The config of the Compose install (deploy/docker) must stay valid as
// settings evolve, with the variables its install.sh writes to the .env.
func TestLoad_DeployConfigIsValid(t *testing.T) {
	for k, v := range map[string]string{
		"INFRALENS_DB_PASSWORD": "placeholder", "INFRALENS_MASTER_KEY": "placeholder",
		"INFRALENS_PUBLIC_URL": "http://127.0.0.1:8083", "INFRALENS_COOKIE_SECURE": "false",
	} {
		t.Setenv(k, v)
	}
	path := filepath.Join(filepath.Dir(examplePath(t)), "../../deploy/docker/services/api/config/config.yml")
	cfg, err := Load(Options{
		Path:     path,
		Defaults: ApplyDefaults,
		Validate: ValidateAPI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.CookieSecure || cfg.Auth.MaxFailedLogins != 5 || cfg.Server.Host != "0.0.0.0" ||
		cfg.Databases.Local.DSN != "postgres://infralens:placeholder@postgres:5432/infralens?sslmode=disable" ||
		cfg.Security.MasterKey != "placeholder" || cfg.CORS.AllowedOrigins[0] != "http://127.0.0.1:8083" ||
		cfg.Notifications.Push.Firebase.Enabled {
		t.Fatalf("unexpected values: %+v", cfg)
	}

}

func TestLoad_RejectsInvalidSettings(t *testing.T) {
	base, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://x")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	cases := map[string]struct{ from, to, want string }{
		"same_site none":      {`cookie_same_site: "lax"`, `cookie_same_site: "none"`, "cookie_secure"},
		"lockout too long":    {`lockout_duration: 15m`, `lockout_duration: 48h`, "auth.lockout_duration"},
		"no lockout":          {`max_failed_logins: 5`, `max_failed_logins: 1000`, "auth.max_failed_logins"},
		"idle above absolute": {`session_idle_timeout: 8h`, `session_idle_timeout: 48h`, "session_idle_timeout"},
		"no master key":       {`master_key: "${INFRALENS_MASTER_KEY}"`, `master_key: ""`, "security.master_key"},
		"two key sources":     {`# master_key_file:`, `master_key_file:`, "exactly one"},
		"sqlite":              {`dialector: "postgres"`, `dialector: "sqlite"`, "postgres"},
		"timeouts too long":   {`command_timeout: 20s`, `command_timeout: 55s`, "shorter than"},
		"interval below 5s":   {`collect_interval: 1m # one`, `collect_interval: 4s # one`, "at least 5s"},
		"keepalive too short": {`keepalive_interval: 15s`, `keepalive_interval: 1s`, "monitoring.keepalive_interval"},
		"max age too short":   {`connection_max_age: 1h`, `connection_max_age: 30s`, "monitoring.connection_max_age"},
		"warning>=critical":   {`cpu: { warning: 85, critical: 95 }`, `cpu: { warning: 95, critical: 85 }`, "alerts.cpu"},
		"short retention":     {`metrics: 720h`, `metrics: 30m`, "retention"},
		"docker timeout":      {`command_timeout: 45s`, `command_timeout: 2m`, "docker.command_timeout"},
		"docker restarts":     {`restarts: { warning: 3, critical: 10 }`, `restarts: { warning: 0, critical: 10 }`, "docker.alerts.restarts"},
		"port clash":          {`health_server_listen_port: 3001`, `health_server_listen_port: 3000`, "must differ"},
		"not a network":       {`allowed_private_networks: []`, `allowed_private_networks: ["10.0.0.1"]`, "allowed_private_networks"},
		"firebase incomplete": {"firebase:\n      enabled: false", "firebase:\n      enabled: true", "firebase.project_id"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(string(base), tc.from) {
				t.Fatalf("example no longer contains %q", tc.from)
			}
			path := filepath.Join(t.TempDir(), "api.yml")
			if err := os.WriteFile(path, []byte(strings.Replace(string(base), tc.from, tc.to, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(Options{
				Path:     path,
				Defaults: ApplyDefaults,
				Validate: ValidateAPI,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

// Without an auth section the API runs with the default sign-in policy.
func TestLoad_WithoutAuthSectionUsesTheDefaults(t *testing.T) {
	base, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://x")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	var kept []string
	inAuth := false
	for _, line := range strings.Split(string(base), "\n") {
		if strings.HasPrefix(line, "auth:") {
			inAuth = true
			continue
		}
		if inAuth && (line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "#")) {
			continue
		}
		inAuth = false
		kept = append(kept, line)
	}
	path := filepath.Join(t.TempDir(), "api.yml")
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Options{
		Path:     path,
		Defaults: ApplyDefaults,
		Validate: ValidateAPI,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Auth
	if a.SessionCookieName != "il_session" || a.CookieSameSite != "lax" || a.SessionIdleTimeout != 8*time.Hour ||
		a.SessionAbsoluteTimeout != 24*time.Hour || a.MaxFailedLogins != 5 || a.LockoutDuration != 15*time.Minute {
		t.Fatalf("defaults %+v", a)
	}
}

// With persistent connections a collection is only its command: the
// connect timeout no longer has to fit in the interval, the command still
// does.
func TestLoad_PersistentConnectionsOnlyNeedTheCommandToFit(t *testing.T) {
	base, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://x")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	load := func(persistent, connect, command string) (*Config, error) {
		yml := string(base)
		for from, to := range map[string]string{
			"persistent_connections: false": "persistent_connections: " + persistent,
			"connect_timeout: 10s":          "connect_timeout: " + connect,
			"command_timeout: 20s":          "command_timeout: " + command,
		} {
			if !strings.Contains(yml, from) {
				t.Fatalf("example no longer contains %q", from)
			}
			yml = strings.Replace(yml, from, to, 1)
		}
		path := filepath.Join(t.TempDir(), "api.yml")
		if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(Options{
			Path:     path,
			Defaults: ApplyDefaults,
			Validate: ValidateAPI,
		})
	}
	cfg, err := load("true", "50s", "20s")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Monitoring.PersistentConnections || cfg.Monitoring.KeepaliveInterval != 15*time.Second ||
		cfg.Monitoring.ConnectionMaxAge != time.Hour {
		t.Fatalf("monitoring %+v", cfg.Monitoring)
	}
	if _, err := load("false", "50s", "20s"); err == nil || !strings.Contains(err.Error(), "connect_timeout + monitoring.command_timeout") {
		t.Fatalf("a new connection per collection must fit connect + command: %v", err)
	}
	if _, err := load("true", "10s", "1m"); err == nil || !strings.Contains(err.Error(), "monitoring.command_timeout must be shorter") {
		t.Fatalf("the command must still fit the interval: %v", err)
	}
}

// A config written before Docker monitoring (no docker timeout) must still load.
func TestLoad_DockerTimeoutDefaultFitsInterval(t *testing.T) {
	base, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://x")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	const line = "command_timeout: 45s"
	if !strings.Contains(string(base), line) {
		t.Fatalf("example no longer contains %q", line)
	}
	path := filepath.Join(t.TempDir(), "api.yml")
	if err := os.WriteFile(path, []byte(strings.Replace(string(base), line, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Options{
		Path:     path,
		Defaults: ApplyDefaults,
		Validate: ValidateAPI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Docker.CommandTimeout != 45*time.Second {
		t.Fatalf("docker timeout %s, want 3/4 of the 1m interval", cfg.Docker.CommandTimeout)
	}
}

// The unhealthy alert is on unless config.yml turns it off.
func TestLoad_UnhealthyAlertsOnByDefault(t *testing.T) {
	base, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://x")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	const line = "    unhealthy: true\n"
	if !strings.Contains(string(base), line) {
		t.Fatalf("example no longer contains %q", line)
	}
	for _, c := range []struct {
		with string
		want bool
	}{{"", true}, {"    unhealthy: false\n", false}} {
		path := filepath.Join(t.TempDir(), "api.yml")
		if err := os.WriteFile(path, []byte(strings.Replace(string(base), line, c.with, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(Options{
			Path:     path,
			Defaults: ApplyDefaults,
			Validate: ValidateAPI,
		})
		if err != nil {
			t.Fatal(err)
		}
		if *cfg.Docker.Alerts.Unhealthy != c.want {
			t.Errorf("with %q: unhealthy alerts %v", c.with, *cfg.Docker.Alerts.Unhealthy)
		}
	}
}

// Push through Firebase needs the project, exactly one source of the service
// account and the web app values; the credentials come from the environment.
func TestLoad_FirebaseNeedsTheProjectOneCredentialSourceAndTheWebApp(t *testing.T) {
	base, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRALENS_DATABASE_DSN", "postgres://x")
	t.Setenv("INFRALENS_MASTER_KEY", "placeholder")
	t.Setenv("INFRALENS_FIREBASE_CREDENTIALS", `{"type":"service_account"}`)
	vapid := strings.Repeat("B", 87)
	enabled := strings.NewReplacer(
		"firebase:\n      enabled: false\n      project_id: \"\"", "firebase:\n      enabled: true\n      project_id: \"infra-push\"",
		`api_key: ""`, `api_key: "AIza-public"`, `messaging_sender_id: ""`, `messaging_sender_id: "123"`,
		`app_id: ""`, `app_id: "1:123:web:abc"`, `vapid_key: ""`, `vapid_key: "`+vapid+`"`,
	).Replace(string(base))
	load := func(text string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "api.yml")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(Options{
			Path:     path,
			Defaults: ApplyDefaults,
			Validate: ValidateAPI,
		})
	}
	cfg, err := load(enabled)
	if err != nil {
		t.Fatal(err)
	}
	f := cfg.Notifications.Push.Firebase
	if !f.Enabled || f.ProjectID != "infra-push" || f.Credentials != `{"type":"service_account"}` || f.Web.VAPIDKey != vapid {
		t.Fatalf("firebase %+v", f)
	}
	for name, tc := range map[string]struct{ from, to, want string }{
		"two credential sources": {`# credentials_file: "/run/secrets/firebase-service-account.json"`,
			`credentials_file: "/run/secrets/key.json"`, "exactly one of"},
		"no web app":    {`app_id: "1:123:web:abc"`, `app_id: ""`, "web.app_id"},
		"bad vapid key": {`vapid_key: "` + vapid + `"`, `vapid_key: "short"`, "web.vapid_key"},
	} {
		if _, err := load(strings.Replace(enabled, tc.from, tc.to, 1)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
