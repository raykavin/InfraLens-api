package dto

import (
	"encoding/json"
	"time"
)

// SettingField is one operational setting. Keys are the config.yml paths;
// durations are in seconds and a flag is 1 (on) or 0 (off).
type SettingField struct {
	Key       string  `json:"key" example:"monitoring.collect_interval"`
	Unit      string  `json:"unit" enums:"seconds,percent,count,points,flag"`
	PerServer bool    `json:"per_server"`
	Value     float64 `json:"value"`
	// Inherited applies without an override: the config.yml value, or the
	// global value for a server exception.
	Inherited float64  `json:"inherited"`
	Override  *float64 `json:"override"`
} // @name SettingField

// Settings is a set of operational settings with its last change.
type Settings struct {
	Fields    []SettingField `json:"fields"`
	UpdatedAt *time.Time     `json:"updated_at"`
	UpdatedBy string         `json:"updated_by"`
	// Problem explains stored overrides not applied at startup (config.yml
	// values apply until they are saved again).
	Problem string `json:"problem,omitempty"`
} // @name Settings

// SettingsRequest replaces the overrides; a key left out (or null)
// inherits.
type SettingsRequest struct {
	// Overrides maps keys to values (durations in seconds); null, like a
	// key left out, inherits.
	Overrides map[string]*float64 `json:"overrides" binding:"required,max=100"`
	// ExpectedUpdatedAt is the updated_at the change is based on, or
	// 0001-01-01T00:00:00Z for a scope never saved. When set and someone
	// saved since, the request fails with 409 ERR_SETTINGS_CHANGED instead
	// of overwriting their change. Left out, the request overwrites.
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at"`
} // @name SettingsRequest

// Values returns the overrides that are set, dropping the inherited (null) ones.
func (r SettingsRequest) Values() map[string]float64 {
	out := make(map[string]float64, len(r.Overrides))
	for k, v := range r.Overrides {
		if v != nil {
			out[k] = *v
		}
	}
	return out
}

// Preferences is the signed-in user's preference document (key → JSON
// value), shared by all their browsers.
type Preferences struct {
	Values    map[string]json.RawMessage `json:"values" swaggertype:"object"`
	UpdatedAt *time.Time                 `json:"updated_at"`
} // @name Preferences

// PreferencesRequest sets keys of the document; null removes a key.
type PreferencesRequest struct {
	Values map[string]json.RawMessage `json:"values" binding:"required,min=1,max=50" swaggertype:"object"`
} // @name PreferencesRequest

// AccessProfile is a built-in profile, its permissions and the SSO roles
// that grant it.
type AccessProfile struct {
	ID          string   `json:"id" enums:"viewer,operator,admin"`
	Permissions []string `json:"permissions"`
	SSORoles    []string `json:"sso_roles"`
} // @name AccessProfile

// AccessCatalog explains how SSO roles become platform permissions.
type AccessCatalog struct {
	Issuer     string `json:"issuer"`
	RolesClaim string `json:"roles_claim"`
	// RevalidateSeconds is how soon a role change or a disabled account in
	// the SSO reaches open sessions.
	RevalidateSeconds float64         `json:"revalidate_seconds"`
	Profiles          []AccessProfile `json:"profiles"`
} // @name AccessCatalog
