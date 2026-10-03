package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"
	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/query"
	"github.com/raykavin/infra-lens/internal/usecase/server"
)

func serverInput(r dto.ServerRequest) server.Input {
	return server.Input{
		Name:              r.Name,
		Description:       r.Description,
		Host:              r.Host,
		Port:              r.Port,
		Username:          r.Username,
		CredentialID:      r.CredentialID,
		Tags:              r.Tags,
		MonitoringEnabled: r.MonitoringEnabled,
	}
}

// SearchServers lists servers with their current state.
//
//	@Summary	Search servers
//	@Tags		servers
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.ServerSearchRequest	true	"Filters, sort and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.ServerListItem]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/search [post]
func (h *Handlers) SearchServers(c *gin.Context) {
	var req dto.ServerSearchRequest
	if !bind(c, &req) {
		return
	}
	f := port.ServerFilter{
		Query:           req.Query,
		Tags:            req.Tags,
		CredentialID:    req.CredentialID,
		IncludeArchived: req.IncludeArchived,
		ArchivedOnly:    req.ArchivedOnly,
		ProblemsOnly:    req.ProblemsOnly,
		Severity:        vo.Severity(req.Severity),
	}
	for _, s := range req.States {
		f.States = append(f.States, vo.Availability(s))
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
	res, err := h.Servers.Search(c.Request.Context(), f, req.Page, sorts)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.ServerListItem(h.Now(), h.interval(), h.dockerInterval())))
}

// ServerTags lists the tags in use.
//
//	@Summary	List server tags
//	@Tags		servers
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=[]string}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/tags [get]
func (h *Handlers) ServerTags(c *gin.Context) {
	tags, err := h.Servers.Tags(c.Request.Context())
	if err != nil {
		h.fail(c, err)
		return
	}
	if tags == nil {
		tags = []string{}
	}
	respond.OK(c, tags)
}

// CreateServer registers a server.
//
//	@Summary	Register a server
//	@Tags		servers
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.ServerRequest	true	"Server"
//	@Success	201		{object}	respond.Response{data=dto.Server}
//	@Failure	400		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Name already in use"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers [post]
func (h *Handlers) CreateServer(c *gin.Context) {
	var req dto.ServerRequest
	if !bind(c, &req) {
		return
	}
	srv, err := h.Servers.Create(c.Request.Context(), serverInput(req))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.Server(*srv))
}

// GetServer returns the server page data. It never connects to the server.
//
//	@Summary	Get a server
//	@Tags		servers
//	@Produce	json
//	@Param		id	path		int	true	"Server ID"
//	@Success	200	{object}	respond.Response{data=dto.ServerDetail}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id} [get]
func (h *Handlers) GetServer(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	d, err := h.Servers.Get(c.Request.Context(), sid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.ServerDetail(d))
}

// UpdateServer changes the registration of a server.
//
//	@Summary	Update a server
//	@Tags		servers
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Server ID"
//	@Param		body	body		dto.ServerRequest	true	"Server"
//	@Success	200		{object}	respond.Response{data=dto.Server}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Name already in use"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id} [patch]
func (h *Handlers) UpdateServer(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	var req dto.ServerRequest
	if !bind(c, &req) {
		return
	}
	srv, err := h.Servers.Update(c.Request.Context(), sid, serverInput(req))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Server(*srv))
}

// SetMonitoring enables or disables monitoring. Disabling stops new
// collections and keeps the history.
//
//	@Summary	Enable or disable monitoring
//	@Tags		servers
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Server ID"
//	@Param		body	body		dto.ToggleRequest	true	"enabled"
//	@Success	200		{object}	respond.Response{data=dto.Server}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/monitoring [patch]
func (h *Handlers) SetMonitoring(c *gin.Context) {
	h.toggleServer(c, h.Servers.SetMonitoring)
}

// SetArchived archives or restores a server. Archived servers are not
// collected; their history is kept.
//
//	@Summary	Archive or restore a server
//	@Tags		servers
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Server ID"
//	@Param		body	body		dto.ToggleRequest	true	"enabled = archived"
//	@Success	200		{object}	respond.Response{data=dto.Server}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/archive [patch]
func (h *Handlers) SetArchived(c *gin.Context) {
	h.toggleServer(c, h.Servers.SetArchived)
}

func (h *Handlers) toggleServer(c *gin.Context, fn func(context.Context, uint, bool) (*entity.Server, error)) {
	sid, ok := id(c)
	if !ok {
		return
	}
	var req dto.ToggleRequest
	if !bind(c, &req) {
		return
	}
	srv, err := fn(c.Request.Context(), sid, *req.Enabled)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Server(*srv))
}

// ScanHostKey reads the host key the server presents and records it as
// pending when it is not the trusted one.
//
//	@Summary	Check the server host key
//	@Tags		servers
//	@Produce	json
//	@Param		id	path		int	true	"Server ID"
//	@Success	200	{object}	respond.Response{data=dto.HostKeyCheck}
//	@Failure	404	{object}	respond.Response
//	@Failure	502	{object}	respond.Response	"Server unreachable"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/host-key/scan [post]
func (h *Handlers) ScanHostKey(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	res, err := h.Servers.ScanHostKey(c.Request.Context(), sid)
	if err != nil {
		var sshErr *port.SSHError
		if errors.As(err, &sshErr) {
			respond.Error(c, http.StatusBadGateway, respond.NewError("ERR_SSH_"+strings.ToUpper(string(sshErr.Category)), sshErr.Category.Message()))
			return
		}
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.HostKeyCheck(res))
}

// TrustHostKey confirms the pending host key after the operator checked
// its fingerprint through a trusted channel.
//
//	@Summary	Trust the presented host key
//	@Tags		servers
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int							true	"Server ID"
//	@Param		body	body		dto.TrustHostKeyRequest	true	"Checked fingerprint"
//	@Success	200		{object}	respond.Response{data=dto.Server}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Fingerprint differs from the presented key"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/host-key/trust [post]
func (h *Handlers) TrustHostKey(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	var req dto.TrustHostKeyRequest
	if !bind(c, &req) {
		return
	}
	srv, err := h.Servers.TrustHostKey(c.Request.Context(), sid, req.Fingerprint)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Server(*srv))
}

// TestConnection connects with the server's credential.
//
//	@Summary	Test the SSH connection
//	@Tags		servers
//	@Produce	json
//	@Param		id	path		int	true	"Server ID"
//	@Success	200	{object}	respond.Response{data=dto.ConnectionResult}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/test-connection [post]
func (h *Handlers) TestConnection(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	res, err := h.Servers.TestConnection(c.Request.Context(), sid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.ConnectionResult(res))
}

// ServerHistory returns bucketed metrics, filesystems, stats and
// availability of a period. Empty buckets are gaps (null values).
//
//	@Summary	Server metrics history
//	@Tags		servers
//	@Produce	json
//	@Param		id			path		int		true	"Server ID"
//	@Param		from		query		string	true	"RFC 3339 start"
//	@Param		to			query		string	true	"RFC 3339 end"
//	@Param		max_points	query		int		false	"Maximum points (1-1000, default 300)"
//	@Success	200			{object}	respond.Response{data=query.History}
//	@Failure	400			{object}	respond.Response
//	@Failure	404			{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/servers/{id}/history [get]
func (h *Handlers) ServerHistory(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	var req dto.HistoryRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Query.History(c.Request.Context(), query.HistoryRequest{
		ServerID:  sid,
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
