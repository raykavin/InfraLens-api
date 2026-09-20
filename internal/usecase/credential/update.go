package credential

import (
	"context"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
)

// Update renames or describes a credential. The key itself never changes:
// rotation creates a new credential.
func (s *Service) Update(ctx context.Context, id uint, name, description string) (*entity.Credential, error) {
	v := &errs.ValidationError{}
	validateText(v, "name", name, true, 100)
	validateText(v, "description", description, false, 500)
	if err := v.OrNil(); err != nil {
		return nil, err
	}
	c, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	c.Name, c.Description = strings.TrimSpace(name), strings.TrimSpace(description)
	err = s.Repo.Update(ctx, c)
	s.Audit.Record(ctx, "credential.update", "credential", &c.ID, c.Name, err, "")
	if err != nil {
		return nil, err
	}
	s.changed(id)
	return c, nil
}
