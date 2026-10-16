package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// User is the identity the provider logs in.
type User struct {
	Subject, Name, Email, Username string
	Roles                          []string
}

type pending struct{ nonce, challenge string }

// Provider is an httptest OIDC server.
type Provider struct {
	*httptest.Server
	ClientID string
	key      *rsa.PrivateKey

	mu            sync.Mutex
	user          User
	codes         map[string]pending
	refresh       map[string]bool
	refreshStatus int
	nonceOverride string
	down          bool
}

// New starts a provider; it is closed with the test.
func New(t testing.TB, clientID string, user User) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{
		ClientID: clientID,
		key:      key,
		user:     user,
		codes:    map[string]pending{},
		refresh:  map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		down := p.down
		p.mu.Unlock()
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// SetDown makes every endpoint answer 503, as an unreachable provider.
func (p *Provider) SetDown(down bool) { p.mu.Lock(); p.down = down; p.mu.Unlock() }

// SetRoles changes the roles of future ID tokens (logins and refreshes).
func (p *Provider) SetRoles(roles ...string) { p.mu.Lock(); p.user.Roles = roles; p.mu.Unlock() }

// RevokeRefresh invalidates every refresh token (as when the user is disabled).
func (p *Provider) RevokeRefresh() { p.mu.Lock(); clear(p.refresh); p.mu.Unlock() }

// FailRefresh makes refresh requests answer with status (0 restores normal behaviour).
func (p *Provider) FailRefresh(status int) { p.mu.Lock(); p.refreshStatus = status; p.mu.Unlock() }

// OverrideNonce puts a different nonce in the next login ID tokens (replay test).
func (p *Provider) OverrideNonce(n string) { p.mu.Lock(); p.nonceOverride = n; p.mu.Unlock() }

// Approve plays the user consenting at the authorization endpoint: it
// returns the code and state the browser would bring back to the callback.
func (p *Provider) Approve(authURL string) (code, state string, err error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	code = random()
	p.mu.Lock()
	p.codes[code] = pending{
		nonce:     q.Get("nonce"),
		challenge: q.Get("code_challenge"),
	}
	p.mu.Unlock()
	return code, q.Get("state"), nil
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
		"jwks_uri": p.URL + "/jwks", "end_session_endpoint": p.URL + "/logout",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &p.key.PublicKey,
		KeyID:     "k1",
		Algorithm: "RS256",
		Use:       "sig",
	}}})
}

// authorize auto-approves (for manual runs against a browser).
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	code, state, err := p.Approve(r.URL.String())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	dest, err := url.Parse(r.URL.Query().Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	q := dest.Query()
	q.Set("code", code)
	q.Set("state", state)
	dest.RawQuery = q.Encode()
	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		req, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != req.challenge {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		nonce := req.nonce
		if p.nonceOverride != "" {
			nonce = p.nonceOverride
		}
		p.issue(w, nonce)
	case "refresh_token":
		if p.refreshStatus != 0 {
			writeJSON(w, p.refreshStatus, map[string]string{"error": "temporarily_unavailable"})
			return
		}
		if !p.refresh[r.Form.Get("refresh_token")] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		delete(p.refresh, r.Form.Get("refresh_token")) // rotation
		p.issue(w, "")
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

// issue writes a token response; the caller holds p.mu.
func (p *Provider) issue(w http.ResponseWriter, nonce string) {
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       p.key,
	}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	now := time.Now()
	claims := map[string]any{
		"iss": p.URL, "sub": p.user.Subject, "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"name": p.user.Name, "email": p.user.Email, "preferred_username": p.user.Username, "roles": p.user.Roles,
		"realm_access": map[string]any{"roles": p.user.Roles},
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	refresh := random()
	p.refresh[refresh] = true
	writeJSON(w, http.StatusOK, map[string]any{"access_token": random(), "token_type": "Bearer", "expires_in": 300,
		"refresh_token": refresh, "id_token": idToken})
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // test server: a write error has no one to report to
}
