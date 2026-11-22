package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/usecase/push"
)

// GetPush returns the Firebase web app configuration browsers obtain their
// push token with (null when push is off) and the signed-in user's push
// devices. The user always comes from the session.
//
//	@Summary	Get my push devices
//	@Tags		account
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.PushStatus}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/account/push [get]
func (h *Handlers) GetPush(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	st, err := h.Push.Status(c.Request.Context(), p.UserID)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PushStatus(st))
}

// SubscribePush stores the Firebase Cloud Messaging token of the signed-in
// user's current browser, after the user allowed notifications in it; the
// token the browser had before, if any, goes. Only the user can do it, from
// their own browser.
//
//	@Summary	Enable push in this browser
//	@Tags		account
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.PushSubscribeRequest	true	"FCM token, the previous one's SHA-256 and a label"
//	@Success	201		{object}	respond.Response{data=dto.PushDevice}
//	@Failure	400		{object}	respond.Response	"invalid token"
//	@Failure	409		{object}	respond.Response	"device limit reached"
//	@Failure	422		{object}	respond.Response	"push is not configured (no Firebase)"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/account/push/subscriptions [post]
func (h *Handlers) SubscribePush(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	var req dto.PushSubscribeRequest
	if !bind(c, &req) {
		return
	}
	sub, err := h.Push.Subscribe(c.Request.Context(), p.UserID, push.SubscribeInput{
		Token:               req.Token,
		PreviousTokenSHA256: req.PreviousTokenSHA256,
		Label:               req.Label,
	})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.PushDevice(*sub))
}

// UnsubscribePush removes one of the signed-in user's push devices.
//
//	@Summary	Revoke a push device
//	@Tags		account
//	@Param		id	path	int	true	"Device ID"
//	@Success	204
//	@Failure	404	{object}	respond.Response	"not one of my devices"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/account/push/subscriptions/{id} [delete]
func (h *Handlers) UnsubscribePush(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	did, ok := id(c)
	if !ok {
		return
	}
	if err := h.Push.Unsubscribe(c.Request.Context(), p.UserID, did); err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}

// TestPush sends a test notification to one of the signed-in user's
// devices. An expired subscription is removed; the outcome is audited.
//
//	@Summary	Send a test notification
//	@Tags		account
//	@Produce	json
//	@Param		id	path		int	true	"Device ID"
//	@Success	200	{object}	respond.Response{data=dto.PushTestResult}
//	@Failure	404	{object}	respond.Response	"not one of my devices"
//	@Failure	422	{object}	respond.Response	"push is not configured (no Firebase)"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/account/push/subscriptions/{id}/test [post]
func (h *Handlers) TestPush(c *gin.Context) {
	p, ok := signedIn(c)
	if !ok {
		return
	}
	did, ok := id(c)
	if !ok {
		return
	}
	r, err := h.Push.Test(c.Request.Context(), p.UserID, did)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PushTestResult(r))
}
