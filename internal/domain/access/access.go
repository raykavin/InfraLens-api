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
	UsersRead          Permission = "users:read"          // the platform's users (accounts, notification recipients)
	UsersWrite         Permission = "users:write"         // create users, set their profile, reset passwords, disable (privileged)
	AuditRead          Permission = "audit:read"          // audit trail
	AccountSelf        Permission = "account:self"        // own preferences and push devices
	AccessRead         Permission = "access:read"         // the profile and permission catalog
)

// Profile is a built-in set of permissions; each user has one.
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

var admin = append(slices.Clone(operator), CredentialsWrite, KeysInstall, SettingsWrite, NotificationsRead, NotificationsWrite, UsersRead,
	UsersWrite, AuditRead)

var profilePermissions = map[Profile][]Permission{
	Viewer:   viewer,
	Operator: operator,
	Admin:    admin,
}

// PermissionsOf returns the permissions a profile grants.
func PermissionsOf(p Profile) []Permission { return slices.Clone(profilePermissions[p]) }

// ParseProfile returns the profile named s, if it is a built-in one.
func ParseProfile(s string) (Profile, bool) {
	p := Profile(s)
	return p, slices.Contains(Profiles, p)
}

// Grants reports whether the profile grants the permission.
func (p Profile) Grants(perm Permission) bool { return slices.Contains(profilePermissions[p], perm) }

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
