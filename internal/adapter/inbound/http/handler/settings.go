package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
)

// GetSettings returns every operational setting: the value in effect, the
// config.yml value it inherits and the override, if any.
//
//	@Summary	Get the operational settings
//	@Tags		settings
//	@Produce	json
//	@Success	200	{object}	respond.Response{data=dto.Settings}
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/settings [get]
func (h *Handlers) GetSettings(c *gin.Context) {
	respond.OK(c, presentation.Settings(h.Settings.Global()))
}

// UpdateSettings replaces the global overrides and applies them without a
// restart. A key left out, or set to its config.yml value, follows the
// configuration file.
//
//	@Summary	Change the operational settings
//	@Tags		settings
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.SettingsRequest	true	"Every override (keys left out or null inherit)"
//	@Success	200		{object}	respond.Response{data=dto.Settings}
//	@Failure	400		{object}	respond.Response	"invalid value; details.field is the setting key"
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Failure	409		{object}	respond.Response	"ERR_SETTINGS_CHANGED: saved by someone else after expected_updated_at"
//	@Router		/settings [put]
func (h *Handlers) UpdateSettings(c *gin.Context) {
	var req dto.SettingsRequest
	if !bind(c, &req) {
		return
	}
	v, err := h.Settings.UpdateGlobal(c.Request.Context(), req.Values(), req.ExpectedUpdatedAt)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Settings(v))
}

// GetServerSettings returns the settings that accept a server exception
// (host alert thresholds), with the global value each one inherits.
//
//	@Summary	Get a server's setting exceptions
//	@Tags		settings
//	@Produce	json
//	@Param		id	path		int	true	"Server ID"
//	@Success	200	{object}	respond.Response{data=dto.Settings}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/servers/{id}/settings [get]
func (h *Handlers) GetServerSettings(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	v, err := h.Settings.Server(c.Request.Context(), sid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Settings(v))
}

// UpdateServerSettings replaces a server's exceptions; an empty set makes
// the server follow the global values again. Each threshold is set as a
// whole (warning and critical together).
//
//	@Summary	Change a server's setting exceptions
//	@Tags		settings
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Server ID"
//	@Param		body	body		dto.SettingsRequest	true	"Every exception (keys left out or null inherit)"
//	@Success	200		{object}	respond.Response{data=dto.Settings}
//	@Failure	400		{object}	respond.Response	"invalid value; details.field is the setting key"
//	@Failure	404		{object}	respond.Response
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Failure	409		{object}	respond.Response	"ERR_SETTINGS_CHANGED: saved by someone else after expected_updated_at"
//	@Router		/servers/{id}/settings [put]
func (h *Handlers) UpdateServerSettings(c *gin.Context) {
	sid, ok := id(c)
	if !ok {
		return
	}
	var req dto.SettingsRequest
	if !bind(c, &req) {
		return
	}
	v, err := h.Settings.UpdateServer(c.Request.Context(), sid, req.Values(), req.ExpectedUpdatedAt)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Settings(v))
}
