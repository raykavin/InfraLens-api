package http

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/middlewares"
	"github.com/raykavin/gobox/oidcauth"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/access"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// SessionVerifier backs gobox's Authorization and RequireRole middlewares
// with the BFF session: the "token" is the opaque session cookie, the
// claims carry the user's revalidated SSO roles, and HasRole applies the
// documented role → profile → permission mapping ("resource:action").
type SessionVerifier struct {
	Auth     *authuc.Service
	Mapping  access.Mapping
	ClientID string

	mu    sync.Mutex
	cache map[[32]byte]cached
}

type cached struct {
	p   *authuc.Principal
	exp time.Time
}

var _ middlewares.TokenVerifier = (*SessionVerifier)(nil)

func (v *SessionVerifier) Verify(ctx context.Context, token string) (oidcauth.Claims, error) {
	p, err := v.Auth.Resolve(ctx, token)
	if err != nil {
		return oidcauth.Claims{}, err
	}
	v.remember(token, p)
	return oidcauth.Claims{
		Sub:               p.Subject,
		Email:             p.Email,
		Name:              p.Name,
		PreferredUsername: p.Username,
		ResourceAccess:    map[string]map[string][]string{v.ClientID: {"roles": p.Roles}},
	}, nil
}

func (v *SessionVerifier) HasRole(claims oidcauth.Claims, permission string) bool {
	return v.Mapping.Allows(claims.ResourceAccess[v.ClientID]["roles"], access.Permission(permission))
}

// remember keeps the principal resolved by Verify for the rest of the same
// request (read by WithPrincipal), so a request resolves its session once.
func (v *SessionVerifier) remember(token string, p *authuc.Principal) {
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cache == nil {
		v.cache = map[[32]byte]cached{}
	}
	if len(v.cache) > 10_000 {
		for k, c := range v.cache {
			if now.After(c.exp) {
				delete(v.cache, k)
			}
		}
	}
	v.cache[sha256.Sum256([]byte(token))] = cached{
		p:   p,
		exp: now.Add(30 * time.Second),
	}
}

func (v *SessionVerifier) recall(token string) (*authuc.Principal, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c, ok := v.cache[sha256.Sum256([]byte(token))]
	if !ok || time.Now().After(c.exp) {
		return nil, false
	}
	return c.p, true
}

// WithPrincipal runs after gobox's Authorization: it exposes the principal
// to handlers and puts the actor in the request context (audit trail).
func (v *SessionVerifier) WithPrincipal(cookie string) gin.HandlerFunc {
	return func(c *gin.Context) {
		tok, _ := c.Cookie(cookie)
		p, ok := v.recall(tok)
		if !ok {
			var err error
			if p, err = v.Auth.Resolve(c.Request.Context(), tok); err != nil {
				c.AbortWithStatusJSON(401, gin.H{"success": false, "message": "Sessão inválida ou expirada"})
				return
			}
		}
		handler.SetPrincipal(c, p)
		c.Request = c.Request.WithContext(userctx.WithActor(c.Request.Context(), userctx.Actor{
			UserID: p.UserID,
			Name:   p.Name,
		}))
		c.Next()
	}
}
