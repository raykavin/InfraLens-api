package keyinstall

import (
	"bytes"
	"context"
	"errors"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

// MaxBulkServers caps one bulk install request.
const MaxBulkServers = 100

// Reasons for servers skipped by a bulk install (stable codes, translated
// by the UI).
const (
	SkipNotFound       = "server_not_found"
	SkipArchived       = "server_archived"
	SkipHostKeyPending = "host_key_not_trusted"
	SkipInvalidUser    = "invalid_remote_user"
)

// BulkInstallRequest installs one credential on several servers with the
// same temporary access. An empty RemoteUser means "each server's own
// monitoring user".
type BulkInstallRequest struct {
	ServerIDs        []uint
	CredentialID     uint
	RemoteUser       string
	Access           Access
	UseForMonitoring bool
}

// BulkResult lists the operations started and the servers skipped.
type BulkResult struct {
	Operations []*Operation
	Skipped    []SkippedServer
}

// StartBulkInstall starts one regular install operation per server, each
// with its own copy of the temporary access (every operation wipes its
// copy when it ends). Servers that cannot be handled are skipped with a
// reason instead of failing the whole request.
func (s *Service) StartBulkInstall(ctx context.Context, req BulkInstallRequest) (*BulkResult, error) {
	defer req.Access.clear()
	if req.Access.empty() {
		return nil, errs.Invalid("access", "a password or a private key for the initial access is required")
	}
	ids := dedupe(req.ServerIDs)
	if len(ids) == 0 || len(ids) > MaxBulkServers {
		return nil, errs.Invalid("server_ids", "select between 1 and 100 servers")
	}
	cred, err := s.Credentials.GetByID(ctx, req.CredentialID)
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return nil, errs.Invalid("credential_id", "credential not found")
	case err != nil:
		return nil, err
	case !cred.IsActive():
		return nil, errs.Invalid("credential_id", "the credential is disabled")
	}

	res := &BulkResult{}
	for _, id := range ids {
		srv, err := s.Servers.GetByID(ctx, id)
		if errors.Is(err, errs.ErrNotFound) {
			res.Skipped = append(res.Skipped, SkippedServer{id, "", SkipNotFound})
			continue
		} else if err != nil {
			return nil, err
		}
		if srv.ArchivedAt != nil {
			res.Skipped = append(res.Skipped, SkippedServer{srv.ID, srv.Name, SkipArchived})
			continue
		}
		user := req.RemoteUser
		if user == "" {
			user = srv.Username
		}
		op, err := s.StartInstall(ctx, InstallRequest{
			ServerID:         srv.ID,
			CredentialID:     cred.ID,
			RemoteUser:       user,
			Access:           req.Access.copy(),
			UseForMonitoring: req.UseForMonitoring,
		})
		var v *errs.ValidationError
		switch {
		case errors.Is(err, ErrHostKeyNotTrusted):
			res.Skipped = append(res.Skipped, SkippedServer{srv.ID, srv.Name, SkipHostKeyPending})
		case errors.As(err, &v):
			res.Skipped = append(res.Skipped, SkippedServer{srv.ID, srv.Name, SkipInvalidUser})
		case err != nil:
			return nil, err
		default:
			res.Operations = append(res.Operations, op)
		}
	}
	return res, nil
}

func (a Access) copy() Access {
	return Access{
		Password:   a.Password,
		PrivateKey: bytes.Clone(a.PrivateKey),
		Passphrase: bytes.Clone(a.Passphrase),
	}
}

func dedupe(ids []uint) []uint {
	seen := make(map[uint]bool, len(ids))
	out := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id != 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
