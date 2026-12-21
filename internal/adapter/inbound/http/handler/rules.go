package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/usecase/rule"
)

// SearchRules lists notification rules by name.
//
//	@Summary	Search notification rules
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.RuleSearchRequest	true	"Filters and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Rule]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/notification-rules/search [post]
func (h *Handlers) SearchRules(c *gin.Context) {
	var req dto.RuleSearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Rules.Search(c.Request.Context(), req.Query, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.Rule))
}

// RuleRecipients lists the users rules can notify, with whether their
// profile (and an enabled account) lets them receive alerts and how many
// browsers have push enabled.
//
//	@Summary	List notification recipients
//	@Tags		notifications
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=[]dto.Recipient}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/notification-rules/recipients [get]
func (h *Handlers) RuleRecipients(c *gin.Context) {
	list, err := h.Rules.Recipients(c.Request.Context())
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Map(list, presentation.Recipient))
}

// CreateRule saves a notification rule with its webhooks and users.
//
//	@Summary	Create a notification rule
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.RuleRequest	true	"Rule"
//	@Success	201		{object}	respond.Response{data=dto.Rule}
//	@Failure	400		{object}	respond.Response	"invalid field"
//	@Failure	409		{object}	respond.Response	"name already in use"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/notification-rules [post]
func (h *Handlers) CreateRule(c *gin.Context) {
	var req dto.RuleRequest
	if !bind(c, &req) {
		return
	}
	r, err := h.Rules.Create(c.Request.Context(), ruleInput(req))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.Rule(*r))
}

// GetRule returns a notification rule.
//
//	@Summary	Get a notification rule
//	@Tags		notifications
//	@Produce	json
//	@Param		id	path		int	true	"Rule ID"
//	@Success	200	{object}	respond.Response{data=dto.Rule}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/notification-rules/{id} [get]
func (h *Handlers) GetRule(c *gin.Context) {
	rid, ok := id(c)
	if !ok {
		return
	}
	r, err := h.Rules.GetByID(c.Request.Context(), rid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Rule(*r))
}

// UpdateRule replaces a notification rule and its recipients. Deliveries
// already created keep going; the next events follow the new rule.
//
//	@Summary	Change a notification rule
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int				true	"Rule ID"
//	@Param		body	body		dto.RuleRequest	true	"Rule"
//	@Success	200		{object}	respond.Response{data=dto.Rule}
//	@Failure	400		{object}	respond.Response	"invalid field"
//	@Failure	404		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"name already in use"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/notification-rules/{id} [patch]
func (h *Handlers) UpdateRule(c *gin.Context) {
	rid, ok := id(c)
	if !ok {
		return
	}
	var req dto.RuleRequest
	if !bind(c, &req) {
		return
	}
	r, err := h.Rules.Update(c.Request.Context(), rid, ruleInput(req))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Rule(*r))
}

// DeleteRule removes a notification rule; its deliveries stay in the
// history until retention.
//
//	@Summary	Delete a notification rule
//	@Tags		notifications
//	@Param		id	path	int	true	"Rule ID"
//	@Success	204
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/notification-rules/{id} [delete]
func (h *Handlers) DeleteRule(c *gin.Context) {
	rid, ok := id(c)
	if !ok {
		return
	}
	if err := h.Rules.Delete(c.Request.Context(), rid); err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}

func ruleInput(r dto.RuleRequest) rule.Input {
	kinds := make([]vo.AlertKind, len(r.Kinds))
	for i, k := range r.Kinds {
		kinds[i] = vo.AlertKind(k)
	}
	return rule.Input{
		Name:            r.Name,
		Description:     r.Description,
		Enabled:         r.Enabled,
		Kinds:           kinds,
		MinSeverity:     vo.Severity(r.MinSeverity),
		OnOpen:          r.OnOpen,
		OnChange:        r.OnChange,
		OnRecovery:      r.OnRecovery,
		ServerIDs:       r.ServerIDs,
		Tags:            r.Tags,
		ComposeProjects: r.ComposeProjects,
		Services:        r.Services,
		Containers:      r.Containers,
		CooldownSeconds: r.CooldownSeconds,
		RepeatSeconds:   r.RepeatSeconds,
		WebhookIDs:      r.WebhookIDs,
		UserIDs:         r.UserIDs,
	}
}
