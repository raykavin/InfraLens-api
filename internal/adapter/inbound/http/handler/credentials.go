package handler

import (
	"context"
	"net/http"
	"regexp"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/httpserver/respond"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/presentation"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
)

// SearchCredentials lists credentials with the number of servers using them.
//
//	@Summary	Search SSH credentials
//	@Tags		credentials
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.CredentialSearchRequest	true	"Filters and page"
//	@Success	200		{object}	respond.Response{data=dto.Page[dto.Credential]}
//	@Failure	400		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/search [post]
func (h *Handlers) SearchCredentials(c *gin.Context) {
	var req dto.CredentialSearchRequest
	if !bind(c, &req) {
		return
	}
	res, err := h.Credentials.Search(c.Request.Context(), port.CredentialFilter{
		Query:  req.Query,
		Status: vo.CredentialStatus(req.Status),
	}, req.Page)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.PageOf(res, presentation.CredentialListItem))
}

// GenerateCredentials generates one or several Ed25519 key pairs.
//
//	@Summary	Generate key pairs
//	@Tags		credentials
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.GenerateCredentialsRequest	true	"Names"
//	@Success	201		{object}	respond.Response{data=[]dto.Credential}
//	@Failure	400		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Name already in use"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/generate [post]
func (h *Handlers) GenerateCredentials(c *gin.Context) {
	var req dto.GenerateCredentialsRequest
	if !bind(c, &req) {
		return
	}
	items := make([]credential.NewCredential, len(req.Items))
	for i, it := range req.Items {
		items[i] = credential.NewCredential{
			Name:        it.Name,
			Description: it.Description,
		}
	}
	list, err := h.Credentials.Generate(c.Request.Context(), items)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.Map(list, presentation.Credential))
}

// ImportCredential imports an existing private key, optionally protected by
// a passphrase. It is stored encrypted and never returned.
//
//	@Summary	Import a private key
//	@Tags		credentials
//	@Accept		json
//	@Produce	json
//	@Param		body	body		dto.ImportCredentialRequest	true	"Key"
//	@Success	201		{object}	respond.Response{data=dto.Credential}
//	@Failure	400		{object}	respond.Response	"Invalid key or passphrase"
//	@Failure	409		{object}	respond.Response	"Name already in use"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/import [post]
func (h *Handlers) ImportCredential(c *gin.Context) {
	var req dto.ImportCredentialRequest
	if !bind(c, &req) {
		return
	}
	in := credential.ImportInput{
		Name:        req.Name,
		Description: req.Description,
		PrivateKey:  []byte(req.PrivateKey),
		Passphrase:  []byte(req.Passphrase),
	}
	cred, err := h.Credentials.Import(c.Request.Context(), in)
	clear(in.PrivateKey)
	clear(in.Passphrase)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Created(c, presentation.Credential(*cred))
}

// GetCredential returns a credential with the servers using it.
//
//	@Summary	Get a credential
//	@Tags		credentials
//	@Produce	json
//	@Param		id	path		int	true	"Credential ID"
//	@Success	200	{object}	respond.Response{data=dto.CredentialDetail}
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/{id} [get]
func (h *Handlers) GetCredential(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	d, err := h.Credentials.Get(c.Request.Context(), cid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.CredentialDetail(d))
}

// UpdateCredential renames a credential.
//
//	@Summary	Update a credential
//	@Tags		credentials
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int							true	"Credential ID"
//	@Param		body	body		dto.UpdateCredentialRequest	true	"Name and description"
//	@Success	200		{object}	respond.Response{data=dto.Credential}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	409		{object}	respond.Response	"Name already in use"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/{id} [patch]
func (h *Handlers) UpdateCredential(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	var req dto.UpdateCredentialRequest
	if !bind(c, &req) {
		return
	}
	cred, err := h.Credentials.Update(c.Request.Context(), cid, req.Name, req.Description)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Credential(*cred))
}

// SetCredentialStatus enables or disables the platform's use of a
// credential. It does not touch authorized_keys on servers.
//
//	@Summary	Enable or disable a credential
//	@Tags		credentials
//	@Accept		json
//	@Produce	json
//	@Param		id		path		int					true	"Credential ID"
//	@Param		body	body		dto.ToggleRequest	true	"enabled"
//	@Success	200		{object}	respond.Response{data=dto.Credential}
//	@Failure	400		{object}	respond.Response
//	@Failure	404		{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/{id}/status [patch]
func (h *Handlers) SetCredentialStatus(c *gin.Context) {
	h.credentialAction(c, func(ctx context.Context, cid uint, on bool) (*entity.Credential, error) {
		return h.Credentials.SetStatus(ctx, cid, on)
	})
}

func (h *Handlers) credentialAction(c *gin.Context, fn func(context.Context, uint, bool) (*entity.Credential, error)) {
	cid, ok := id(c)
	if !ok {
		return
	}
	var req dto.ToggleRequest
	if !bind(c, &req) {
		return
	}
	cred, err := fn(c.Request.Context(), cid, *req.Enabled)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.OK(c, presentation.Credential(*cred))
}

// DeleteCredential removes an unused credential from the platform.
//
//	@Summary	Delete a credential
//	@Tags		credentials
//	@Param		id	path	int	true	"Credential ID"
//	@Success	204
//	@Failure	404	{object}	respond.Response
//	@Failure	409	{object}	respond.Response	"Credential in use"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/{id} [delete]
func (h *Handlers) DeleteCredential(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	if err := h.Credentials.Delete(c.Request.Context(), cid); err != nil {
		h.fail(c, err)
		return
	}
	respond.NoContent(c)
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// DownloadPublicKey downloads the public key in authorized_keys format.
// There is no endpoint for the private key.
//
//	@Summary	Download the public key
//	@Tags		credentials
//	@Produce	plain
//	@Param		id	path		int	true	"Credential ID"
//	@Success	200	{string}	string
//	@Failure	404	{object}	respond.Response
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/{id}/public-key [get]
func (h *Handlers) DownloadPublicKey(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	d, err := h.Credentials.Get(c.Request.Context(), cid)
	if err != nil {
		h.fail(c, err)
		return
	}
	name := unsafeFileChars.ReplaceAllString(d.Credential.Name, "_")
	c.Header("Content-Disposition", `attachment; filename="`+name+`.pub"`)
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(d.Credential.PublicKey+"\n"))
}

// RotateCredential creates the successor key pair and, for every server
// using the credential, installs and verifies the new key before switching
// the server to it. The old key stays authorized until removed explicitly.
//
//	@Summary	Rotate a credential
//	@Tags		credentials
//	@Produce	json
//	@Param		id	path		int	true	"Credential ID"
//	@Success	202	{object}	respond.Response{data=dto.Rotation}
//	@Failure	404	{object}	respond.Response
//	@Failure	409	{object}	respond.Response	"Credential disabled"
//	@Failure	401	{object}	respond.Response	"no valid session"
//	@Failure	403	{object}	respond.Response	"missing permission (or CSRF token on mutating requests)"
//	@Router		/credentials/{id}/rotate [post]
func (h *Handlers) RotateCredential(c *gin.Context) {
	cid, ok := id(c)
	if !ok {
		return
	}
	res, err := h.Keys.Rotate(c.Request.Context(), cid)
	if err != nil {
		h.fail(c, err)
		return
	}
	respond.Accepted(c, presentation.Rotation(res))
}
