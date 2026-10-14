package access

import (
	"slices"
	"testing"
)

var mapping = Mapping{
	Viewer:   {"il-viewer"},
	Operator: {"il-operator"},
	Admin:    {"il-admin", "platform-admins"},
}

func TestMapping_DeniesUnknownRoles(t *testing.T) {
	if p := mapping.Profiles([]string{"offline_access", "IL-ADMIN"}); len(p) != 0 {
		t.Fatalf("unknown or differently cased roles granted %v", p)
	}
	if mapping.Allows(nil, ServersRead) {
		t.Fatal("no roles must allow nothing")
	}
}

func TestMapping_ProfilesAndEffectivePermissions(t *testing.T) {
	roles := []string{"il-viewer", "il-operator", "other"}
	if got := mapping.Profiles(roles); !slices.Equal(got, []Profile{Viewer, Operator}) {
		t.Fatalf("profiles %v", got)
	}
	if got := mapping.Recognized(roles); !slices.Equal(got, []string{"il-viewer", "il-operator"}) {
		t.Fatalf("recognized %v", got)
	}
	perms := Effective(mapping.Profiles(roles))
	if !slices.Contains(perms, ServersWrite) || slices.Contains(perms, CredentialsWrite) {
		t.Fatalf("operator permissions %v", perms)
	}
	if !slices.IsSorted(perms) {
		t.Fatal("effective permissions not sorted")
	}
}

func TestProfiles_PrivilegedOperationsAreAdminOnly(t *testing.T) {
	for _, perm := range []Permission{CredentialsWrite, KeysInstall, SettingsWrite, NotificationsWrite, NotificationsRead, AuditRead, UsersRead} {
		if slices.Contains(PermissionsOf(Viewer), perm) || slices.Contains(PermissionsOf(Operator), perm) {
			t.Fatalf("%s granted below admin", perm)
		}
		if !mapping.Allows([]string{"platform-admins"}, perm) {
			t.Fatalf("admin lacks %s", perm)
		}
	}
	if !mapping.Allows([]string{"il-viewer"}, AccountSelf) {
		t.Fatal("every profile manages its own account")
	}
}

func TestProfiles_PlatformOperationsViewFromOperatorUp(t *testing.T) {
	if slices.Contains(PermissionsOf(Viewer), PlatformRead) {
		t.Fatal("viewers see the operations view of the platform")
	}
	if !slices.Contains(PermissionsOf(Operator), PlatformRead) || !slices.Contains(PermissionsOf(Admin), PlatformRead) {
		t.Fatal("operators and admins lack the operations view of the platform")
	}
}
