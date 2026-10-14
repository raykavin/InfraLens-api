package access

import (
	"slices"
	"sort"
)

// Permission is one action on one resource, e.g. "servers:write".
type Permission string

// Permissions of the platform.
const (
	MonitoringRead     Permission = "monitoring:read"     // overview, live events
	SystemRead         Permission = "system:read"         // running configuration summary
	PlatformRead       Permission = "platform:read"       // operations view of the platform itself (NOC)
	ServersRead        Permission = "servers:read"        // servers, metrics, history
	ServersWrite       Permission = "servers:write"       // register, edit, archive, host keys, connection tests
	ContainersRead     Permission = "containers:read"     // containers and their history
	ContainersWrite    Permission = "containers:write"    // per-container monitoring policy, Docker monitoring switch
	AlertsRead         Permission = "alerts:read"         // alerts
	IncidentsRead      Permission = "incidents:read"      // incidents
	CredentialsRead    Permission = "credentials:read"    // SSH credentials (public data only)
	CredentialsWrite   Permission = "credentials:write"   // generate, import, rotate, disable, delete (privileged)
	KeysInstall        Permission = "keys:install"        // install/remove public keys on servers (privileged)
	SettingsRead       Permission = "settings:read"       // global operational settings
	SettingsWrite      Permission = "settings:write"      // change global operational settings (privileged)
	NotificationsRead  Permission = "notifications:read"  // webhooks, rules, deliveries
	NotificationsWrite Permission = "notifications:write" // manage webhooks and rules (privileged)
	UsersRead          Permission = "users:read"          // users known to the platform (notification recipients)
	AuditRead          Permission = "audit:read"          // audit trail
	AccountSelf        Permission = "account:self"        // own preferences and push devices
	AccessRead         Permission = "access:read"         // the role and permission catalog
)

// Profile is a built-in set of permissions granted through SSO roles.
type Profile string

// Profiles, from least to most privileged.
const (
	Viewer   Profile = "viewer"
	Operator Profile = "operator"
	Admin    Profile = "admin"
)

// Profiles lists the built-in profiles in order of privilege.
var Profiles = []Profile{Viewer, Operator, Admin}

var viewer = []Permission{MonitoringRead, SystemRead, ServersRead, ContainersRead, AlertsRead, IncidentsRead, AccountSelf, AccessRead}

var operator = append(slices.Clone(viewer), ServersWrite, ContainersWrite, CredentialsRead, SettingsRead, PlatformRead)

var admin = append(slices.Clone(operator), CredentialsWrite, KeysInstall, SettingsWrite, NotificationsRead, NotificationsWrite, UsersRead, AuditRead)

var profilePermissions = map[Profile][]Permission{
	Viewer:   viewer,
	Operator: operator,
	Admin:    admin,
}

// PermissionsOf returns the permissions a profile grants.
func PermissionsOf(p Profile) []Permission { return slices.Clone(profilePermissions[p]) }

// Mapping assigns SSO roles to each profile (configured, case-sensitive).
type Mapping map[Profile][]string

// Profiles returns the profiles granted by the SSO roles; none when no
// role is recognized, which denies all access.
func (m Mapping) Profiles(roles []string) []Profile {
	var out []Profile
	for _, p := range Profiles {
		for _, r := range m[p] {
			if slices.Contains(roles, r) {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Recognized returns the subset of roles that the mapping knows.
func (m Mapping) Recognized(roles []string) []string {
	var out []string
	for _, r := range roles {
		for _, p := range Profiles {
			if slices.Contains(m[p], r) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// Effective is the union of the permissions of the given profiles, sorted.
func Effective(profiles []Profile) []Permission {
	set := map[Permission]bool{}
	for _, p := range profiles {
		for _, perm := range profilePermissions[p] {
			set[perm] = true
		}
	}
	out := make([]Permission, 0, len(set))
	for perm := range set {
		out = append(out, perm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Allows reports whether the SSO roles grant the permission.
func (m Mapping) Allows(roles []string, perm Permission) bool {
	for _, p := range m.Profiles(roles) {
		if slices.Contains(profilePermissions[p], perm) {
			return true
		}
	}
	return false
}
