package credential

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// SetStatus enables or disables a credential in the platform. Disabling
// stops its use by the collector and by key operations; it does NOT remove
// the public key from authorized_keys on servers, which is a separate
// remote operation.
func (s *Service) SetStatus(ctx context.Context, id uint, active bool) (*entity.Credential, error) {
	c, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	op := "credential.enable"
	if active {
		c.Status, c.DisabledAt = vo.CredentialActive, nil
	} else {
		now := s.Now()
		c.Status, c.DisabledAt = vo.CredentialDisabled, &now
		op = "credential.disable"
	}
	err = s.Repo.Update(ctx, c)
	s.Audit.Record(ctx, op, "credential", &c.ID, c.Name, err, "")
	if err != nil {
		return nil, err
	}
	s.changed(id)
	return c, nil
}
