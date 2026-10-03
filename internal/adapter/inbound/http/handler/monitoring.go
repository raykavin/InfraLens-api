package handler

import (
	"cmp"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/query"
)

// Overview returns the fleet summary.
//
//	@Summary	Fleet overview
//	@Tags		monitoring
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=port.Overview}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/overview [get]
func (h *Handlers) Overview(c *gin.Context) {
	o, err := h.Query.Overview(c.Request.Context())
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, o)
}

// ServerTrends returns the CPU and memory sparkline of every server in one
// response (gaps are null).
//
//	@Summary	Server sparklines
//	@Tags		monitoring
//	@Produce	json
//	@Param		minutes	query		int	false	"Window in minutes (15-1440, default 60)"
//	@Success	200		{object}	respond.Response{data=query.Trends[port.TrendPoint]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/trends [get]
func (h *Handlers) ServerTrends(c *gin.Context) {
	var req dto.TrendRequest
	if !bind(c, &req) {
		return
	}
	var res *query.Trends[port.TrendPoint]
	res, err := h.Query.ServerTrends(c.Request.Context(), cmp.Or(req.Minutes, 60))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, res)
}

// SearchAlerts lists alerts.
//
//	@Summary	Search alerts
//	@Tags		monitoring
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.AlertSearchRequest	true	"Filters and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Alert]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/alerts/search [post]
func (h *Handlers) SearchAlerts(c *gin.Context) {
	var req dto.AlertSearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Query.SearchAlerts(c.Request.Context(), port.AlertFilter{
		ServerID: req.ServerID,
		Status:   req.Status,
		Severity: vo.Severity(req.Severity),
		Kind:     vo.AlertKind(req.Kind),
		Resource: req.Resource,
		Query:    req.Query,
	}, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.Alert))
}

// GetAlert returns an alert with its history.
//
//	@Summary	Get an alert
//	@Tags		monitoring
//	@Produce	json
//	@Param		id	path		int	true	"Alert ID"
//	@Success	200	{object}	respond.Response{data=dto.AlertDetail}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/alerts/{id} [get]
func (h *Handlers) GetAlert(c *gin.Context) {
	aid, ok := id(c)
	if !ok {
		return
	}
	d, err := h.Query.GetAlert(c.Request.Context(), aid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.AlertDetail(d))
}

// SearchIncidents lists incidents.
//
//	@Summary	Search incidents
//	@Tags		monitoring
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.IncidentSearchRequest	true	"Filters and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Incident]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/incidents/search [post]
func (h *Handlers) SearchIncidents(c *gin.Context) {
	var req dto.IncidentSearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Query.SearchIncidents(c.Request.Context(), port.IncidentFilter{
		ServerID: req.ServerID,
		Status:   req.Status,
		Cause:    vo.ErrorCategory(req.Cause),
		From:     req.From,
		To:       req.To,
	}, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.Incident(h.Now())))
}

// GetIncident returns an incident.
//
//	@Summary	Get an incident
//	@Tags		monitoring
//	@Produce	json
//	@Param		id	path		int	true	"Incident ID"
//	@Success	200	{object}	respond.Response{data=dto.Incident}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/incidents/{id} [get]
func (h *Handlers) GetIncident(c *gin.Context) {
	iid, ok := id(c)
	if !ok {
		return
	}
	i, err := h.Query.GetIncident(c.Request.Context(), iid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Incident(h.Now())(*i))
}

// SearchAudit lists administrative events.
//
//	@Summary	Search audit events
//	@Tags		audit
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.AuditSearchRequest	true	"Query and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.AuditEvent]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/audit/search [post]
func (h *Handlers) SearchAudit(c *gin.Context) {
	var req dto.AuditSearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Audit.Search(c.Request.Context(), req.Query, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.AuditEvent))
}

// System returns the read-only operational configuration and the
// collector state. Configuration changes require a restart.
//
//	@Summary	Operational settings and collector state
//	@Tags		system
//	@Produce	json
//	@Success	200	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/system [get]
func (h *Handlers) System(c *gin.Context) {
	respond.OK(c, h.SystemInfo(c.Request.Context()))
}

// PlatformStatus returns the operations view of the platform itself: API
// traffic, database, collectors, notification pipeline, retention and
// sign-in, plus a summary of the monitored environment. It always answers
// 200: a signal that cannot be read (e.g. the database is down) makes its
// part "unknown". The status is computed at most every few seconds and
// shared by every caller.
//
//	@Summary	Operations view of the platform
//	@Tags		platform
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.PlatformStatus}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/platform/status [get]
func (h *Handlers) PlatformStatus(c *gin.Context) {
	respond.OK(c, presentation.PlatformStatus(h.Platform.Status(c.Request.Context())))
}

// Health reports database reachability and collector liveness. It is
// served on the separate health port (GET /healthz), outside /api/v1:
// 200 when healthy, 503 otherwise.
func (h *Handlers) Health(c *gin.Context) {
	report, healthy := h.HealthCheck(c.Request.Context())
	if !healthy {
		c.JSON(http.StatusServiceUnavailable, respond.Response{
			Success: false,
			Message: "unhealthy",
			Data:    report,
		})
		return
	}
	respond.OK(c, report)
}
