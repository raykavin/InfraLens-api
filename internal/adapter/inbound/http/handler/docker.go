package handler

import (
	"cmp"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"
	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/query"
	"github.com/raykavin/infra-lens/internal/usecase/server"
)

// ServerDocker returns the Docker monitoring state of a server.
//
//	@Summary	Docker state of a server
//	@Tags		docker
//	@Produce	json
//	@Param		id	path		int	true	"Server ID"
//	@Success	200	{object}	respond.Response{data=dto.ServerDocker}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/docker [get]
func (h *Handlers) ServerDocker(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	d, err := h.Query.Docker(c.Request.Context(), sid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.ServerDocker(d, h.Now(), h.dockerInterval()))
}

// SetServerDocker enables or disables container monitoring (observation
// only; nothing changes on the server).
//
//	@Summary	Enable or disable Docker monitoring
//	@Tags		docker
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Server ID"
//	@Param		body	body		dto.ToggleRequest	true	"Enabled"
//	@Success	200		{object}	respond.Response{data=dto.Server}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/docker [patch]
func (h *Handlers) SetServerDocker(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	var req dto.ToggleRequest
	if !bind(c, &req) {
		return
	}
	srv, err := h.Servers.SetDocker(c.Request.Context(), sid, *req.Enabled)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Server(*srv))
}

// SearchContainers lists containers of all servers.
//
//	@Summary	Search containers
//	@Tags		docker
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.ContainerSearchRequest	true	"Filters, sort and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Container]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/containers/search [post]
func (h *Handlers) SearchContainers(c *gin.Context) {
	var req dto.ContainerSearchRequest
	if !bind(c, &req) {
		return
	}
	f := port.ContainerFilter{
		ServerID:       req.ServerID,
		Query:          req.Query,
		States:         req.States,
		Health:         req.Health,
		IncludeRemoved: req.IncludeRemoved,
		ProblemsOnly:   req.ProblemsOnly,
	}
	var sorts []pagination.Sort
	if req.Sort != "" {
		dir := pagination.Asc
		if req.Order == "desc" {
			dir = pagination.Desc
		}
		sorts = append(sorts, pagination.Sort{
			Field:     req.Sort,
			Direction: dir,
		})
	}
	res, err := h.Query.SearchContainers(c.Request.Context(), f, req.Page, sorts)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.ContainerListItem(h.Now(), h.dockerInterval())))
}

// GetContainer returns a container with its configuration and events.
//
//	@Summary	Get a container
//	@Tags		docker
//	@Produce	json
//	@Param		id	path		int	true	"Container ID (infra-lens)"
//	@Success	200	{object}	respond.Response{data=dto.ContainerDetail}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/containers/{id} [get]
func (h *Handlers) GetContainer(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	d, err := h.Query.GetContainer(c.Request.Context(), cid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.ContainerDetail(d, h.Now(), h.dockerInterval()))
}

// ContainerHistory returns the bucketed metrics of a container. Empty
// buckets are gaps (null values).
//
//	@Summary	Container metrics history
//	@Tags		docker
//	@Produce	json
//	@Param		id			path		int		true	"Container ID (infra-lens)"
//	@Param		from		query		string	true	"RFC 3339 start"
//	@Param		to			query		string	true	"RFC 3339 end"
//	@Param		max_points	query		int		false	"Maximum points (1-1000, default 300)"
//	@Success	200			{object}	respond.Response{data=query.ContainerHistory}
//	@Failure	400			{object}	respond.Response
//	@Failure	404			{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/containers/{id}/history [get]
func (h *Handlers) ContainerHistory(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	var req dto.HistoryRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Query.ContainerHistory(c.Request.Context(),
		query.HistoryRequest{
			ServerID:  cid,
			From:      req.From,
			To:        req.To,
			MaxPoints: req.MaxPoints,
		})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, res)
}

// ContainerTrends returns the CPU and memory sparkline of up to 100
// containers in one response (gaps are null).
//
//	@Summary	Container sparklines
//	@Tags		docker
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.ContainerTrendRequest	true	"Container IDs and window"
//	@Success	200		{object}	respond.Response{data=query.Trends[port.ContainerTrendPoint]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/containers/trends [post]
func (h *Handlers) ContainerTrends(c *gin.Context) {
	var req dto.ContainerTrendRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Query.ContainerTrends(c.Request.Context(), req.IDs, cmp.Or(req.Minutes, 60))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, res)
}

// SetContainerPolicy sets "must keep running", "ignore alerts" and whether
// a failing health check raises an alert (null follows the global
// setting) for the container's identity (kept across recreations).
//
//	@Summary	Set container preferences
//	@Tags		docker
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int							true	"Container ID (infra-lens)"
//	@Param		body	body		dto.ContainerPolicyRequest	true	"Preferences"
//	@Success	200		{object}	respond.Response{data=dto.ContainerPolicyRequest}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/containers/{id}/policy [patch]
func (h *Handlers) SetContainerPolicy(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	var req dto.ContainerPolicyRequest
	if !bind(c, &req) {
		return
	}
	p, err := h.Servers.SetContainerPolicy(c.Request.Context(), cid, server.ContainerPolicyInput{
		ExpectRunning:   *req.ExpectRunning,
		IgnoreAlerts:    *req.IgnoreAlerts,
		UnhealthyAlerts: req.UnhealthyAlerts,
	})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, dto.ContainerPolicyRequest{
		ExpectRunning:   &p.ExpectRunning,
		IgnoreAlerts:    &p.IgnoreAlerts,
		UnhealthyAlerts: p.UnhealthyAlerts,
	})
}
