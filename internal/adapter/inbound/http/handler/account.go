package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	authuc "github.com/raykavin/infra-lens/internal/usecase/auth"
)

// GetPreferences returns the signed-in user's preferences, shared by all
// their browsers. The user always comes from the session.
//
//	@Summary	Get my preferences
//	@Tags		account
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.Preferences}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/account/preferences [get]
func (h *Handlers) GetPreferences(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	out, err := h.Account.Preferences(c.Request.Context(), p.UserID)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Preferences(out))
}

// UpdatePreferences sets keys of the signed-in user's preferences; a null
// value removes the key. Other keys are kept.
//
//	@Summary	Change my preferences
//	@Tags		account
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.PreferencesRequest	true	"Keys to set (null removes)"
//	@Success	200		{object}	respond.Response{data=dto.Preferences}
//	@Failure	400		{object}	respond.Response	"invalid key or document too large"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/account/preferences [patch]
func (h *Handlers) UpdatePreferences(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	var req dto.PreferencesRequest
	if !bind(c, &req) {
		return
	}
	out, err := h.Account.UpdatePreferences(c.Request.Context(), p.UserID, port.Preferences(req.Values))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Preferences(out))
}

// signedIn returns the session principal; it answers 401 itself when the
// request has none.
func signedIn(c *gin.Context) (*authuc.Principal, bool) {
	p, ok := PrincipalOf(c)
	if !ok {
		respond.Unauthorized(c, respond.NewError("ERR_UNAUTHENTICATED", "Sessão inválida ou expirada"))
	}
	return p, ok
}

// AccessInfo names the SSO that assigns the roles.
type AccessInfo struct {
	Issuer     string
	RolesClaim string
}

// GetAccess returns the role catalog: the built-in profiles, their
// permissions and the SSO roles that grant each one. Roles are assigned in
// the SSO; the platform only maps them.
//
//	@Summary	Get the role and permission catalog
//	@Tags		access
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.AccessCatalog}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/access [get]
func (h *Handlers) GetAccess(c *gin.Context) {
	respond.OK(c, presentation.AccessCatalog(h.Access.Issuer, h.Access.RolesClaim,
		h.Auth.Cfg.RevalidateInterval, h.Auth.Cfg.Mapping))
}
