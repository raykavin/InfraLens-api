package server

import (
	"context"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/port"
)

// Search lists servers with their current status.
func (s *Service) Search(ctx context.Context, f port.ServerFilter, page pagination.Page, sorts []pagination.Sort) (pagination.Result[port.ServerListItem], error) {
	return s.Servers.Search(ctx, f, page, sorts)
}

// Tags lists the tags in use.
func (s *Service) Tags(ctx context.Context) ([]string, error) {
	return s.Servers.ListTags(ctx)
}
