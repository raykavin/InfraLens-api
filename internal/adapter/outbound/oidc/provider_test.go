package oidc

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"testing"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/oidc/oidctest"
	"github.com/raykavin/infra-lens/internal/port"
)

func TestProvider_StartsWhileTheSSOIsDownAndRecovers(t *testing.T) {
	idp := oidctest.New(t, "infra-lens", oidctest.User{
		Subject: "u-1",
		Roles:   []string{"r"},
	})
	idp.SetDown(true)
	p := New(Config{
		IssuerURL:             idp.URL,
		ClientID:              "infra-lens",
		ClientSecret:          "s",
		RedirectURI:           "http://app.test/cb",
		Scopes:                []string{"openid"},
		RolesClaim:            "roles",
		PostLogoutRedirectURI: "http://app.test/login",
	})
	ctx := context.Background()
	if _, err := p.AuthURL(ctx, "state", "verifier", "nonce"); err == nil {
		t.Fatal("login started without discovery")
	}
	if _, err := p.Refresh(ctx, "rt"); err == nil || errors.Is(err, port.ErrGrantRejected) {
		t.Fatalf("an unreachable provider must be a transient failure, got %v", err)
	}
	if u := p.EndSessionURL(ctx, "idt"); u != "" {
		t.Fatalf("logout url while down: %q", u)
	}

	idp.SetDown(false)
	raw, err := p.AuthURL(ctx, "state", "verifier", "nonce")
	if err != nil {
		t.Fatalf("no recovery after the provider came back: %v", err)
	}
	u, _ := url.Parse(raw)
	if q := u.Query(); q.Get("nonce") != "nonce" || q.Get("state") != "state" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize url %s", raw)
	}
}

func TestRolesAt_ClientRolePathWithDottedClientID(t *testing.T) {
	p := New(Config{
		ClientID:   "infra.lens",
		RolesClaim: "resource_access.{client_id}.roles",
	})
	claims := map[string]any{"resource_access": map[string]any{"infra.lens": map[string]any{"roles": []any{"il-admin", 7}}}}
	if got := rolesAt(claims, p.path); !slices.Equal(got, []string{"il-admin"}) {
		t.Fatalf("roles %v", got)
	}
	if got := rolesAt(map[string]any{"groups": "ops"}, []string{"groups"}); !slices.Equal(got, []string{"ops"}) {
		t.Fatalf("single string claim %v", got)
	}
	if got := rolesAt(claims, []string{"missing", "roles"}); got == nil || len(got) != 0 {
		t.Fatalf("missing claim %v", got)
	}
}
