package credential

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/port"
)

// Search lists credentials with their usage count.
func (s *Service) Search(ctx context.Context, f port.CredentialFilter, page pagination.Page) (pagination.Result[port.CredentialListItem], error) {
	return s.Repo.Search(ctx, f, page)
}
