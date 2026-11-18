package handler

import (
	"fmt"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
)

// SearchDeliveries lists notification deliveries, newest first.
//
//	@Summary	Search notification deliveries
//	@Tags		notifications
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.DeliverySearchRequest	true	"Filters and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Delivery]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401		{object}	respond.Response	"no valid session"
//	@Failure	403		{object}	respond.Response	"missing permission or CSRF token"
//	@Router		/notification-deliveries/search [post]
func (h *Handlers) SearchDeliveries(c *gin.Context) {
	var req dto.DeliverySearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Deliveries.Search(c.Request.Context(), port.DeliveryFilter{
		Status:  req.Status,
		Channel: req.Channel,
		Query:   req.Query,
		AlertID: req.AlertID,
	}, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.Delivery))
}

// GetDelivery returns a delivery with its payload and attempts.
//
//	@Summary	Get a notification delivery
//	@Tags		notifications
//	@Produce	json
//	@Param		id	path		int	true	"Delivery ID"
//	@Success	200	{object}	respond.Response{data=dto.DeliveryDetail}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission"
//	@Router		/notification-deliveries/{id} [get]
func (h *Handlers) GetDelivery(c *gin.Context) {
	n, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || n == 0 {
		respond.NotFound(c, respond.NewError("ERR_NOT_FOUND", fmt.Sprintf("Invalid identifier %q", c.Param("id"))))
		return
	}
	d, err := h.Deliveries.GetByID(c.Request.Context(), n)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.DeliveryDetail(d))
}
