package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/usecase/keyinstall"
)

func access(a dto.AccessRequest) keyinstall.Access {
	out := keyinstall.Access{Password: a.Password}
	if a.PrivateKey != "" {
		out.PrivateKey = []byte(a.PrivateKey)
	}
	if a.Passphrase != "" {
		out.Passphrase = []byte(a.Passphrase)
	}
	return out
}

// InstallKey starts installing a managed public key with a temporary
// access credential, kept in memory only for this operation. Progress is
// available at GET /key-operations/{id} and through SSE.
//
//	@Summary	Install a public key on a server
//	@Tags		key-operations
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.InstallKeyRequest	true	"Target, key and temporary access"
//	@Success	202		{object}	respond.Response{data=keyinstall.Operation}
//	@Failure	400		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Host key not trusted"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/key-operations/install [post]
func (h *Handlers) InstallKey(c *gin.Context) {
	var req dto.InstallKeyRequest
	if !bind(c, &req) {
		return
	}
	op, err := h.Keys.StartInstall(c.Request.Context(), keyinstall.InstallRequest{
		ServerID:         req.ServerID,
		CredentialID:     req.CredentialID,
		RemoteUser:       req.RemoteUser,
		Access:           access(req.Access),
		UseForMonitoring: req.UseForMonitoring,
	})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Accepted(c, op)
}

// InstallKeysBulk starts one install operation per selected server, all
// with the same temporary access (kept in memory only). Servers that can't
// be handled (archived, host identity not confirmed, ...) are listed as
// skipped; each started operation reports progress like a single install.
//
//	@Summary	Install a public key on several servers
//	@Tags		key-operations
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.BulkInstallKeyRequest	true	"Servers, key and temporary access"
//	@Success	202		{object}	respond.Response{data=dto.BulkInstall}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/key-operations/install-bulk [post]
func (h *Handlers) InstallKeysBulk(c *gin.Context) {
	var req dto.BulkInstallKeyRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Keys.StartBulkInstall(c.Request.Context(), keyinstall.BulkInstallRequest{
		ServerIDs:        req.ServerIDs,
		CredentialID:     req.CredentialID,
		RemoteUser:       req.RemoteUser,
		Access:           access(req.Access),
		UseForMonitoring: req.UseForMonitoring,
	})
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Accepted(c, presentation.BulkInstall(res))
}

// RemoveKey starts removing a managed public key from a server account.
//
//	@Summary	Remove a public key from a server
//	@Tags		key-operations
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.RemoveKeyRequest	true	"Target, key and optional temporary access"
//	@Success	202		{object}	respond.Response{data=keyinstall.Operation}
//	@Failure	400		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Host key not trusted or key in use for monitoring"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/key-operations/remove [post]
func (h *Handlers) RemoveKey(c *gin.Context) {
	var req dto.RemoveKeyRequest
	if !bind(c, &req) {
		return
	}
	r := keyinstall.RemoveRequest{
		ServerID:     req.ServerID,
		CredentialID: req.CredentialID,
		RemoteUser:   req.RemoteUser,
	}
	if req.Access != nil {
		r.Access = access(*req.Access)
	}
	op, err := h.Keys.StartRemove(c.Request.Context(), r)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Accepted(c, op)
}

// GetKeyOperation returns the progress of a key operation. Operations are
// kept in memory for 30 minutes after they finish.
//
//	@Summary	Get a key operation
//	@Tags		key-operations
//	@Produce	json
//	@Param		id	path		string	true	"Operation ID"
//	@Success	200	{object}	respond.Response{data=keyinstall.Operation}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/key-operations/{id} [get]
func (h *Handlers) GetKeyOperation(c *gin.Context) {
	op, err := h.Keys.Get(c.Param("id"))
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, op)
}
