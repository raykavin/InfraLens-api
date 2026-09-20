package credential

import (
	"context"
	"fmt"
)

// Delete removes a credential that no server uses. Like disabling, it does
// not touch authorized_keys on any server.
func (s *Service) Delete(ctx context.Context, id uint) error {
	c, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return err
	}
	servers, err := s.Servers.ListByCredential(ctx, id)
	if err != nil {
		return err
	}
	if len(servers) > 0 {
		return fmt.Errorf("%w (%d)", ErrInUse, len(servers))
	}
	err = s.Repo.Delete(ctx, id)
	s.Audit.Record(ctx, "credential.delete", "credential", &c.ID, c.Name, err, c.Fingerprint)
	if err != nil {
		return err
	}
	s.changed(id)
	return nil
}
