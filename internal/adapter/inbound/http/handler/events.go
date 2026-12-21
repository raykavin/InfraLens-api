package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	authz "github.com/raykavin/infra-lens/internal/domain/access"
)

// Events streams change notifications (Server-Sent Events). On connect,
// and whenever events were dropped because the client was slow, it sends
// "resync": the client then reloads its data through the REST API. Events
// only say what changed; they never carry secrets. The session is checked
// again at every keepalive: when it ended (logout, expiry, a new password
// or a disabled account) the stream sends "session_expired" and closes.
//
//	@Summary	Change notifications (SSE)
//	@Tags		system
//	@Produce	text/event-stream
//	@Success	200	{string}	string	"event stream"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/events [get]
func (h *Handlers) Events(c *gin.Context) {
	sub := h.Hub.Subscribe()
	defer sub.Close()

	// The server's WriteTimeout would cut the stream; lift it for this response.
	_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Time{}) // unsupported writers keep the default
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no") // nginx: do not buffer
	c.Status(http.StatusOK)

	keepalive := time.NewTicker(h.Keepalive)
	defer keepalive.Stop()
	w := c.Writer
	send := func(event string, data any) bool {
		b, err := json.Marshal(data)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		w.Flush()
		return true
	}
	if !send("resync", gin.H{"at": h.Now()}) {
		return
	}
	ctx := c.Request.Context()
	tok, _ := c.Cookie(h.Cookies.Name)
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-sub.C:
			if !send(e.Type, e) {
				return
			}
		case <-sub.Lagged:
			if !send("resync", gin.H{"at": h.Now()}) {
				return
			}
		case <-keepalive.C:
			if p, err := h.Auth.Resolve(ctx, tok); err != nil || !slices.Contains(p.Permissions, authz.MonitoringRead) {
				send("session_expired", gin.H{"at": h.Now()})
				return
			}
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			w.Flush()
		}
	}
}
