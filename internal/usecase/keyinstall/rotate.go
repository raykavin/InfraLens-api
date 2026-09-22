package keyinstall

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// RotationResult lists the per-server operations of a rotation.
type RotationResult struct {
	Credential *entity.Credential
	Operations []*Operation
	Skipped    []SkippedServer
}

// SkippedServer is a server the rotation could not handle automatically.
type SkippedServer struct {
	ServerID uint
	Name     string
	Reason   string
}

// Rotate creates the successor of a credential and, for every server
// using it, installs the new key with the current key as access, verifies
// it and only then switches the server to the new credential. The old key
// stays authorized until it is removed explicitly (StartRemove) and the
// old credential stays active until disabled; nothing is lost if a step
// fails.
func (s *Service) Rotate(ctx context.Context, credentialID uint) (*RotationResult, error) {
	old, err := s.Credentials.GetByID(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	servers, err := s.Servers.ListByCredential(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	next, err := s.Creds.CreateRotation(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	res := &RotationResult{Credential: next}
	for _, srv := range servers {
		if srv.ArchivedAt != nil {
			res.Skipped = append(res.Skipped, SkippedServer{srv.ID, srv.Name, "server is archived"})
			continue
		}
		auth, err := s.Creds.Auth(old)
		if err != nil {
			return nil, err
		}
		op, err := s.StartInstall(ctx, InstallRequest{
			ServerID:         srv.ID,
			CredentialID:     next.ID,
			RemoteUser:       srv.Username,
			Access:           Access{PrivateKey: auth.PrivateKeyPEM},
			UseForMonitoring: true,
		})
		if err != nil {
			res.Skipped = append(res.Skipped, SkippedServer{srv.ID, srv.Name, err.Error()})
			continue
		}
		res.Operations = append(res.Operations, op)
	}
	return res, nil
}
