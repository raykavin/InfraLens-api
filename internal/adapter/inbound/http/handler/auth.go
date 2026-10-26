package handler

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/dto"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
)

// loginCookie binds a login request to the browser that started it.
const loginCookie = "il_login"

// principalKey is where the session middleware stores the principal.
const principalKey = "il_principal"

// SetPrincipal stores the request's principal (used by the session middleware).
func SetPrincipal(c *gin.Context, p *authuc.Principal) { c.Set(principalKey, p) }

// PrincipalOf returns the request's principal, set by the session middleware.
func PrincipalOf(c *gin.Context) (*authuc.Principal, bool) {
	v, ok := c.Get(principalKey)
	p, _ := v.(*authuc.Principal)
	return p, ok && p != nil
}

// Login starts the Authorization Code flow with PKCE; without SSO it goes
// straight back to the application.
//
//	@Summary	Start an SSO login
//	@Tags		auth
//	@Param		redirect_uri	query	string	false	"Path to return to after login (same application only)"
//	@Success	302
//	@Router		/auth/login [get]
func (h *Handlers) Login(c *gin.Context) {
	if !h.Auth.SSO() {
		// Nothing to sign in to: the next API call opens the default session.
		c.Redirect(http.StatusFound, h.appURL(c.Query("redirect_uri")))
		return
	}
	authURL, browser, err := h.Auth.StartLogin(c.Request.Context(), c.Query("redirect_uri"))
	if err != nil {
		h.Log.WithError(err).Error("login could not start")
		c.Redirect(http.StatusFound, h.appURL("/login?erro=interno"))
		return
	}
	h.setLoginCookie(c, browser, int(h.Cookies.MaxLogin/time.Second))
	c.Redirect(http.StatusFound, authURL)
}

// Callback completes the login: validates state, browser binding, code,
// ID token and nonce, then opens the session.
//
//	@Summary	SSO login callback
//	@Tags		auth
//	@Success	302
//	@Router		/auth/callback [get]
func (h *Handlers) Callback(c *gin.Context) {
	browser, _ := c.Cookie(loginCookie)
	h.setLoginCookie(c, "", -1)
	if c.Query("error") != "" {
		// The provider's description is not echoed back.
		c.Redirect(http.StatusFound, h.appURL("/login?erro=provedor"))
		return
	}
	tok, returnTo, expires, err := h.Auth.CompleteLogin(c.Request.Context(), c.Query("state"), c.Query("code"), browser, c.Request.UserAgent())
	switch {
	case errors.Is(err, authuc.ErrNoAccess):
		c.Redirect(http.StatusFound, h.appURL("/login?erro=sem-acesso"))
		return
	case errors.Is(err, authuc.ErrLoginInvalid):
		h.Log.WithError(err).Info("login rejected")
		c.Redirect(http.StatusFound, h.appURL("/login?erro=login"))
		return
	case err != nil:
		h.Log.WithError(err).Error("login failed")
		c.Redirect(http.StatusFound, h.appURL("/login?erro=interno"))
		return
	}
	h.setCookie(c, h.Cookies.Name, tok, h.Cookies.Path, int(time.Until(expires)/time.Second))
	c.Redirect(http.StatusFound, h.appURL(returnTo))
}

// Session returns the signed-in user and their effective permissions.
//
//	@Summary	Current session
//	@Tags		auth
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.Session}
//	@Failure	401	{object}	respond.Response
//	@Router		/auth/session [get]
func (h *Handlers) Session(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	out := dto.Session{
		User: dto.SessionUser{
			ID:       p.UserID,
			Subject:  p.Subject,
			Name:     p.Name,
			Email:    p.Email,
			Username: p.Username,
		},
		Roles:     p.Roles,
		ExpiresAt: p.ExpiresAt,
		SSO:       h.Auth.SSO(),
	}
	for _, pr := range p.Profiles {
		out.Profiles = append(out.Profiles, string(pr))
	}
	for _, perm := range p.Permissions {
		out.Permissions = append(out.Permissions, string(perm))
	}
	respond.OK(c, out)
}

// Logout ends the session, if any (CSRF protected), and returns the
// provider logout URL. It works with an expired session too, so signing
// out always clears the cookie.
//
//	@Summary	Log out
//	@Tags		auth
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.Logout}
//	@Failure	403	{object}	respond.Response	"missing CSRF token"
//	@Router		/auth/logout [post]
func (h *Handlers) Logout(c *gin.Context) {
	tok, _ := c.Cookie(h.Cookies.Name)
	logoutURL, err := h.Auth.Logout(c.Request.Context(), tok)
	h.setCookie(c, h.Cookies.Name, "", h.Cookies.Path, -1)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, dto.Logout{LogoutURL: logoutURL})
}

// DefaultSession signs a browser without a valid session in as the default
// administrator when no SSO is configured; with one it does nothing. It
// runs before the authentication middleware, which then finds the new
// session in this same request.
func (h *Handlers) DefaultSession(c *gin.Context) {
	if h.Auth.SSO() {
		c.Next()
		return
	}
	ctx := c.Request.Context()
	tok, _ := c.Cookie(h.Cookies.Name)
	_, err := h.Auth.Resolve(ctx, tok)
	if !errors.Is(err, authuc.ErrUnauthenticated) && !errors.Is(err, authuc.ErrNoAccess) {
		c.Next() // a valid session, or a failure the authentication reports
		return
	}
	tok, expires, err := h.Auth.OpenDefault(ctx, c.Request.UserAgent())
	if err != nil {
		h.fail(c, err)
		c.Abort()
		return
	}
	h.setCookie(c, h.Cookies.Name, tok, h.Cookies.Path, int(time.Until(expires)/time.Second))
	cookies := c.Request.Cookies()
	c.Request.Header.Del("Cookie")
	for _, ck := range cookies {
		if ck.Name != h.Cookies.Name {
			c.Request.AddCookie(ck)
		}
	}
	c.Request.AddCookie(&http.Cookie{
		Name:  h.Cookies.Name,
		Value: tok,
	})
	c.Next()
}

// setLoginCookie always uses SameSite=Lax: the provider's redirect back to
// the callback is a cross-site navigation, where a Strict cookie is not sent.
func (h *Handlers) setLoginCookie(c *gin.Context, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     loginCookie,
		Value:    value,
		Path:     "/api/v1/auth",
		Domain:   h.Cookies.Domain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.Cookies.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handlers) setCookie(c *gin.Context, name, value, path string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		Domain:   h.Cookies.Domain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.Cookies.Secure,
		SameSite: h.Cookies.SameSite,
	})
}

// appURL resolves an application path against the configured app URL.
func (h *Handlers) appURL(path string) string {
	base, err := url.Parse(h.Cookies.AppURL)
	if err != nil || base.Scheme == "" {
		return path
	}
	ref, err := url.Parse(authuc.SafeReturnTo(path))
	if err != nil {
		return base.String()
	}
	return base.ResolveReference(ref).String()
}
