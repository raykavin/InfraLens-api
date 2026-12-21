package access

import (
	"slices"
	"testing"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

func TestParseProfile_OnlyBuiltInProfiles(t *testing.T) {
	for _, s := range []string{"viewer", "operator", "admin"} {
		if _, ok := ParseProfile(s); !ok {
			t.Errorf("%s not recognized", s)
		}
	}
	for _, s := range []string{"", "Admin", "root", "superuser"} {
		if _, ok := ParseProfile(s); ok {
			t.Errorf("%q recognized", s)
		}
	}
}

func TestProfiles_EffectivePermissions(t *testing.T) {
	perms := Effective([]Profile{Viewer, Operator})
	if !slices.Contains(perms, ServersWrite) || slices.Contains(perms, CredentialsWrite) {
		t.Fatalf("operator permissions %v", perms)
	}
	if !slices.IsSorted(perms) {
		t.Fatal("effective permissions not sorted")
	}
	if Profile("unknown").Grants(MonitoringRead) {
		t.Fatal("an unknown profile grants nothing")
	}
}

func TestProfiles_PrivilegedOperationsAreAdminOnly(t *testing.T) {
	for _, perm := range []Permission{CredentialsWrite, KeysInstall, SettingsWrite, NotificationsWrite, NotificationsRead, AuditRead,
		UsersRead, UsersWrite} {
		if Viewer.Grants(perm) || Operator.Grants(perm) {
			t.Fatalf("%s granted below admin", perm)
		}
		if !Admin.Grants(perm) {
			t.Fatalf("admin lacks %s", perm)
		}
	}
	if !Viewer.Grants(AccountSelf) {
		t.Fatal("every profile manages its own account")
	}
}

func TestProfiles_PlatformOperationsViewFromOperatorUp(t *testing.T) {
	if Viewer.Grants(PlatformRead) {
		t.Fatal("viewers see the operations view of the platform")
	}
	if !Operator.Grants(PlatformRead) || !Admin.Grants(PlatformRead) {
		t.Fatal("operators and admins lack the operations view of the platform")
	}
}

func TestCredentials_UsernameAndPasswordRules(t *testing.T) {
	if got := NormalizeUsername("  Ana.Souza "); got != "ana.souza" {
		t.Fatalf("normalized %q", got)
	}
	check := func(f func(*errs.ValidationError)) bool {
		v := &errs.ValidationError{}
		f(v)
		return v.OrNil() == nil
	}
	for _, u := range []string{"ana", "ana.souza", "ops-1", "a_b"} {
		if !check(func(v *errs.ValidationError) { ValidateUsername(v, "username", u) }) {
			t.Errorf("username %q refused", u)
		}
	}
	for _, u := range []string{"", "a", ".ana", "ana souza", "ana@x", "ção"} {
		if check(func(v *errs.ValidationError) { ValidateUsername(v, "username", u) }) {
			t.Errorf("username %q accepted", u)
		}
	}
	if !check(func(v *errs.ValidationError) { ValidatePassword(v, "password", "correct horse battery", "ana") }) {
		t.Error("a passphrase refused")
	}
	for _, p := range []string{"short", "anaanaanaana"[:11], "ANA.SOUZA.01"} {
		user := "ana.souza.01"
		if check(func(v *errs.ValidationError) { ValidatePassword(v, "password", p, user) }) {
			t.Errorf("password %q accepted", p)
		}
	}
}
