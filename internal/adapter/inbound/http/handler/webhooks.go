package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/usecase/webhook"
)

// SearchWebhooks lists webhooks without their secrets.
//
//	@Summary	Search webhooks
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.WebhookSearchRequest	true	"Filters and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Webhook]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/webhooks/search [post]
func (h *Handlers) SearchWebhooks(c *gin.Context) {
	var req dto.WebhookSearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Webhooks.Search(c.Request.Context(), req.Query, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.Webhook))
}

// WebhookPolicy returns the limits every webhook stays within now.
//
//	@Summary	Get the webhook limits
//	@Tags		notifications
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.WebhookPolicy}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/webhooks/policy [get]
func (h *Handlers) WebhookPolicy(c *gin.Context) {
	respond.OK(c, presentation.WebhookPolicy(h.Webhooks.Limits()))
}

// CreateWebhook registers a webhook. The secret is stored encrypted and
// never returned.
//
//	@Summary	Create a webhook
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.WebhookRequest	true	"Webhook (secret required)"
//	@Success	201		{object}	respond.Response{data=dto.Webhook}
//	@Failure	400		{object}	respond.Response	"invalid field"
//	@Failure	409		{object}	respond.Response	"name already in use"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/webhooks [post]
func (h *Handlers) CreateWebhook(c *gin.Context) {
	var req dto.WebhookRequest
	if !bind(c, &req) {
		return
	}
	v, err := h.Webhooks.Create(c.Request.Context(), webhookInput(req))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.Webhook(v))
}

// GetWebhook returns a webhook without its secrets.
//
//	@Summary	Get a webhook
//	@Tags		notifications
//	@Produce	json
//	@Param		id	path		int	true	"Webhook ID"
//	@Success	200	{object}	respond.Response{data=dto.Webhook}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/webhooks/{id} [get]
func (h *Handlers) GetWebhook(c *gin.Context) {
	wid, ok := id(c)
	if !ok {
		return
	}
	v, err := h.Webhooks.GetByID(c.Request.Context(), wid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Webhook(v))
}

// UpdateWebhook replaces the editable fields of a webhook. A null or absent
// secret, absent headers and null header values keep the stored values.
//
//	@Summary	Change a webhook
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Webhook ID"
//	@Param		body	body		dto.WebhookRequest	true	"Webhook (secret and header values optional)"
//	@Success	200		{object}	respond.Response{data=dto.Webhook}
//	@Failure	400		{object}	respond.Response	"invalid field"
//	@Failure	404		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"name already in use"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/webhooks/{id} [patch]
func (h *Handlers) UpdateWebhook(c *gin.Context) {
	wid, ok := id(c)
	if !ok {
		return
	}
	var req dto.WebhookRequest
	if !bind(c, &req) {
		return
	}
	v, err := h.Webhooks.Update(c.Request.Context(), wid, webhookInput(req))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Webhook(v))
}

// DeleteWebhook removes a webhook and its secret for good.
//
//	@Summary	Delete a webhook
//	@Tags		notifications
//	@Param		id	path	int	true	"Webhook ID"
//	@Success	204
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/webhooks/{id} [delete]
func (h *Handlers) DeleteWebhook(c *gin.Context) {
	wid, ok := id(c)
	if !ok {
		return
	}
	if err := h.Webhooks.Delete(c.Request.Context(), wid); err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}

// TestWebhook sends one signed test event (type "test", test: true), with a
// single attempt, even to a disabled webhook. The outcome is audited; a
// refused or failed send is still a 200 that describes it.
//
//	@Summary	Send a test event
//	@Tags		notifications
//	@Produce	json
//	@Param		id	path		int	true	"Webhook ID"
//	@Success	200	{object}	respond.Response{data=dto.WebhookTestResult}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/webhooks/{id}/test [post]
func (h *Handlers) TestWebhook(c *gin.Context) {
	wid, ok := id(c)
	if !ok {
		return
	}
	r, err := h.Webhooks.Test(c.Request.Context(), wid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.WebhookTestResult(r))
}

func webhookInput(r dto.WebhookRequest) webhook.Input {
	in := webhook.Input{
		Name:           r.Name,
		Description:    r.Description,
		URL:            r.URL,
		Enabled:        r.Enabled,
		Secret:         r.Secret,
		TimeoutSeconds: r.TimeoutSeconds,
		MaxAttempts:    r.MaxAttempts,
	}
	if r.Headers != nil {
		in.Headers = make([]webhook.Header, len(r.Headers))
		for i, hd := range r.Headers {
			in.Headers[i] = webhook.Header{
				Name:  hd.Name,
				Value: hd.Value,
			}
		}
	}
	return in
}
