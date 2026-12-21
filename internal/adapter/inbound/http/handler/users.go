package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/usecase/user"
)

// ListUsers returns every account, never a password.
//
//	@Summary	List the users
//	@Tags		users
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=[]dto.User}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/users [get]
func (h *Handlers) ListUsers(c *gin.Context) {
	list, err := h.Users.List(c.Request.Context())
	if err != nil {
		h.fail(c, err)
		return
	}
	now := h.Now()
	respond.OK(c, presentation.Map(list, func(u entity.User) dto.User { return presentation.User(u, now) }))
}

// CreateUser adds an account with its first password.
//
//	@Summary	Create a user
//	@Tags		users
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.UserCreateRequest	true	"The account"
//	@Success	201		{object}	respond.Response{data=dto.User}
//	@Failure	400		{object}	respond.Response	"invalid input, or the username is taken (details.field)"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission (or CSRF token)"
//	@Router		/users [post]
func (h *Handlers) CreateUser(c *gin.Context) {
	var req dto.UserCreateRequest
	if !bind(c, &req) {
		return
	}
	u, err := h.Users.Create(c.Request.Context(), user.CreateInput{Username: req.Username, Name: req.Name, Email: req.Email,
		Profile: req.Profile, Password: req.Password})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.User(*u, h.Now()))
}

// UpdateUser changes an account's name, e-mail, profile and whether it is
// disabled. Disabling ends its sessions. Nobody disables or demotes
// themselves, and the last enabled administrator stays.
//
//	@Summary	Update a user
//	@Tags		users
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int						true	"User ID"
//	@Param		body	body		dto.UserUpdateRequest	true	"The changes"
//	@Success	200		{object}	respond.Response{data=dto.User}
//	@Failure	400		{object}	respond.Response	"invalid input"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission (or CSRF token)"
//	@Failure	404		{object}	respond.Response	"unknown user"
//	@Failure	409		{object}	respond.Response	"ERR_OWN_ACCOUNT or ERR_LAST_ADMIN"
//	@Router		/users/{id} [patch]
func (h *Handlers) UpdateUser(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	uid, ok := id(c)
	if !ok {
		return
	}
	var req dto.UserUpdateRequest
	if !bind(c, &req) {
		return
	}
	u, err := h.Users.Update(c.Request.Context(), p.UserID, uid, user.UpdateInput{Name: req.Name, Email: req.Email,
		Profile: req.Profile, Disabled: *req.Disabled})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.User(*u, h.Now()))
}

// ResetUserPassword sets an account's password, unlocks it and ends its
// sessions.
//
//	@Summary	Reset a user's password
//	@Tags		users
//	@Accept		json
//	@Param		id		path	int							true	"User ID"
//	@Param		body	body	dto.PasswordResetRequest	true	"The new password"
//	@Success	204
//	@Failure	400	{object}	respond.Response	"invalid password (details.field)"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token)"
//	@Failure	404	{object}	respond.Response	"unknown user"
//	@Router		/users/{id}/password [post]
func (h *Handlers) ResetUserPassword(c *gin.Context) {
	uid, ok := id(c)
	if !ok {
		return
	}
	var req dto.PasswordResetRequest
	if !bind(c, &req) {
		return
	}
	if err := h.Users.ResetPassword(c.Request.Context(), uid, req.Password); err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}
