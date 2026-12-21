package handler

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/dto"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
)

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

// Login checks a username and password and opens a session in an HttpOnly
// cookie. Unknown users, wrong passwords and locked accounts get the same
// answer; repeated wrong passwords lock the account for a while.
//
//	@Summary	Sign in
//	@Tags		auth
//	@Accept		json
//	@Param		body	body	dto.LoginRequest	true	"Username and password"
//	@Success	204
//	@Failure	400	{object}	respond.Response	"invalid input"
//	@Failure	401	{object}	respond.Response	"ERR_INVALID_CREDENTIALS: unknown user, wrong password or locked account"
//	@Failure	403	{object}	respond.Response	"ERR_ACCOUNT_DISABLED, or a missing CSRF token"
//	@Failure	429	{object}	respond.Response	"too many attempts from this address"
//	@Router		/auth/login [post]
func (h *Handlers) Login(c *gin.Context) {
	var req dto.LoginRequest
	if !bind(c, &req) {
		return
	}
	sess, err := h.Auth.Login(c.Request.Context(), req.Username, req.Password, c.Request.UserAgent())
	if err != nil {
		h.fail(c, err)
		return
	}
	h.setSession(c, sess)
	respond.NoContent(c)
}

// SetupStatus says whether the first access is still pending: no account
// has a password, and the first person to set one becomes the administrator.
//
//	@Summary	Is the first access pending?
//	@Tags		auth
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.SetupStatus}
//	@Router		/auth/setup [get]
func (h *Handlers) SetupStatus(c *gin.Context) {
	required, err := h.Auth.SetupRequired(c.Request.Context())
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, dto.SetupStatus{Required: required})
}

// Setup is the first access: it creates the administrator (once) and signs
// them in.
//
//	@Summary	First access: create the administrator
//	@Tags		auth
//	@Accept		json
//	@Param		body	body	dto.SetupRequest	true	"The administrator"
//	@Success	204
//	@Failure	400	{object}	respond.Response	"invalid input"
//	@Failure	403	{object}	respond.Response	"missing CSRF token"
//	@Failure	409	{object}	respond.Response	"ERR_SETUP_DONE: the administrator already exists"
//	@Failure	429	{object}	respond.Response	"too many attempts from this address"
//	@Router		/auth/setup [post]
func (h *Handlers) Setup(c *gin.Context) {
	var req dto.SetupRequest
	if !bind(c, &req) {
		return
	}
	sess, err := h.Auth.Setup(c.Request.Context(), authuc.SetupInput{Username: req.Username, Name: req.Name,
		Password: req.Password}, c.Request.UserAgent())
	if err != nil {
		h.fail(c, err)
		return
	}
	h.setSession(c, sess)
	respond.NoContent(c)
}

// Session returns the signed-in user and their effective permissions.
//
//	@Summary	Get the current session
//	@Tags		auth
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.Session}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Router		/auth/session [get]
func (h *Handlers) Session(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	out := dto.Session{
		User:      dto.SessionUser{ID: p.UserID, Username: p.Username, Name: p.Name, Email: p.Email},
		Profiles:  []string{string(p.Profile)},
		ExpiresAt: p.ExpiresAt,
	}
	for _, perm := range p.Permissions {
		out.Permissions = append(out.Permissions, string(perm))
	}
	respond.OK(c, out)
}

// Logout ends the session, if any (CSRF protected). It works with an
// expired session too, so signing out always clears the cookie.
//
//	@Summary	Sign out
//	@Tags		auth
//	@Success	204
//	@Failure	403	{object}	respond.Response	"missing CSRF token"
//	@Router		/auth/logout [post]
func (h *Handlers) Logout(c *gin.Context) {
	tok, _ := c.Cookie(h.Cookies.Name)
	err := h.Auth.Logout(c.Request.Context(), tok)
	h.setCookie(c, "", -1)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}

// ChangePassword replaces the signed-in user's password after checking the
// current one; their other sessions end.
//
//	@Summary	Change my password
//	@Tags		account
//	@Accept		json
//	@Param		body	body	dto.PasswordChangeRequest	true	"Current and new password"
//	@Success	204
//	@Failure	400	{object}	respond.Response	"wrong current password or invalid new one (details.field)"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token)"
//	@Router		/account/password [post]
func (h *Handlers) ChangePassword(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	var req dto.PasswordChangeRequest
	if !bind(c, &req) {
		return
	}
	if err := h.Auth.ChangePassword(c.Request.Context(), p, req.CurrentPassword, req.NewPassword); err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}

func (h *Handlers) setSession(c *gin.Context, s *authuc.Session) {
	h.setCookie(c, s.Token, int(s.TTL/time.Second))
}

func (h *Handlers) setCookie(c *gin.Context, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     h.Cookies.Name,
		Value:    value,
		Path:     h.Cookies.Path,
		Domain:   h.Cookies.Domain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.Cookies.Secure,
		SameSite: h.Cookies.SameSite,
	})
}
