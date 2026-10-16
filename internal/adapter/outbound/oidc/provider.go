package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/raykavin/gobox/oidcauth"
	"golang.org/x/oauth2"

	"github.com/raykavin/infra-lens/internal/port"
)

// Config of the OIDC client.
type Config struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string
	// RolesClaim is a dot path into the ID token claims, e.g. "realm_access.roles",
	// "resource_access.{client_id}.roles", "roles" or "groups".
	RolesClaim            string
	PostLogoutRedirectURI string
}

// Provider implements port.IdentityProvider.
type Provider struct {
	cfg  Config
	path []string

	mu       sync.Mutex
	flow     *oidcauth.Flow
	verifier *gooidc.IDTokenVerifier
	// discovered is set once discovery succeeded; read without the lock,
	// which a discovery in progress holds for up to discoveryTimeout.
	discovered atomic.Bool
}

// Ready reports whether discovery succeeded, so logins can start. It never
// calls the provider.
func (p *Provider) Ready() bool { return p.discovered.Load() }

var _ port.IdentityProvider = (*Provider)(nil)

// discoveryTimeout bounds one discovery attempt (it runs under the lock).
const discoveryTimeout = 10 * time.Second

// New returns a provider that discovers the issuer on first use and retries
// until it succeeds, so the API and its collector start while the SSO is
// unreachable; logins fail until then.
func New(cfg Config) *Provider {
	path := strings.Split(cfg.RolesClaim, ".")
	for i, k := range path {
		if k == "{client_id}" {
			path[i] = cfg.ClientID // after splitting: client IDs may contain dots
		}
	}
	return &Provider{
		cfg:  cfg,
		path: path,
	}
}

// Discover runs discovery now (used at startup to report an unreachable SSO early).
func (p *Provider) Discover(ctx context.Context) error {
	_, _, err := p.ready(ctx)
	return err
}

// ready returns the flow and ID token verifier, discovering them if needed.
// gobox's Flow does its own discovery; the second one feeds the ID token
// verifier, which gobox doesn't provide.
func (p *Provider) ready(ctx context.Context) (*oidcauth.Flow, *gooidc.IDTokenVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.flow != nil {
		return p.flow, p.verifier, nil
	}
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	flow, err := oidcauth.NewFlow(ctx, oidcauth.FlowConfig{
		IssuerURL:    p.cfg.IssuerURL,
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		RedirectURI:  p.cfg.RedirectURI,
		Scopes:       p.cfg.Scopes,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("oidc flow: %w", err)
	}
	prov, err := gooidc.NewProvider(ctx, p.cfg.IssuerURL)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc discovery: %w", err)
	}
	p.flow, p.verifier = flow, prov.Verifier(&gooidc.Config{ClientID: p.cfg.ClientID})
	p.discovered.Store(true)
	return p.flow, p.verifier, nil
}

func (p *Provider) AuthURL(ctx context.Context, state, verifier, nonce string) (string, error) {
	flow, _, err := p.ready(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(flow.AuthCodeURL(state, verifier))
	if err != nil {
		return "", fmt.Errorf("oidc authorize url: %w", err)
	}
	// gobox's Flow takes no extra parameters: add the nonce (OIDC Core 3.1.2.1).
	q := u.Query()
	q.Set("nonce", nonce)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *Provider) Exchange(ctx context.Context, code, verifier string) (*port.Identity, error) {
	flow, idv, err := p.ready(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := flow.Exchange(ctx, code, verifier)
	if err != nil {
		return nil, fmt.Errorf("oidc exchange: %w", err)
	}
	return p.identity(ctx, idv, tok, true)
}

func (p *Provider) Refresh(ctx context.Context, refreshToken string) (*port.Identity, error) {
	flow, idv, err := p.ready(ctx)
	if err != nil {
		return nil, err // transient: the session is kept within the grace period
	}
	tok, err := flow.Refresh(ctx, refreshToken)
	if err != nil {
		var re *oauth2.RetrieveError
		// An answer from the token endpoint refusing the grant is permanent;
		// anything else (network, 5xx) is transient and retried later.
		if errors.As(err, &re) && re.Response != nil && re.Response.StatusCode >= 400 && re.Response.StatusCode < 500 {
			return nil, fmt.Errorf("%w: %s", port.ErrGrantRejected, re.ErrorCode)
		}
		return nil, fmt.Errorf("oidc refresh: %w", err)
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = refreshToken // providers without rotation keep the old one valid
	}
	return p.identity(ctx, idv, tok, false)
}

// EndSessionURL is "" when the provider has no end_session_endpoint or is
// unreachable: the local session still ends.
func (p *Provider) EndSessionURL(ctx context.Context, idToken string) string {
	flow, _, err := p.ready(ctx)
	if err != nil {
		return ""
	}
	return flow.EndSessionURL(idToken, p.cfg.PostLogoutRedirectURI)
}

func (p *Provider) identity(ctx context.Context, idv *gooidc.IDTokenVerifier, tok *oauth2.Token, required bool) (*port.Identity, error) {
	id := &port.Identity{Tokens: port.TokenSet{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
	}}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		if required {
			return nil, errors.New("oidc: token response without id_token (is the openid scope requested?)")
		}
		return id, nil // a refresh without an ID token: tokens only, roles unchanged
	}
	idt, err := idv.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("oidc id token: %w", err)
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, fmt.Errorf("oidc id token claims: %w", err)
	}
	id.Issuer, id.Subject, id.Nonce, id.HasIDToken = idt.Issuer, idt.Subject, idt.Nonce, true
	id.Tokens.IDToken = raw
	id.Name, _ = claims["name"].(string)
	id.Email, _ = claims["email"].(string)
	id.Username, _ = claims["preferred_username"].(string)
	id.Roles = rolesAt(claims, p.path)
	return id, nil
}

// rolesAt walks a dot path and returns the string list (or single string) found there.
func rolesAt(claims map[string]any, path []string) []string {
	var cur any = claims
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return []string{}
		}
		cur = m[key]
	}
	out := []string{}
	switch v := cur.(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, v)
	}
	return out
}
