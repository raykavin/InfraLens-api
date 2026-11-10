package webhook

import (
	"context"

	"github.com/raykavin/gobox/pagination"
)

// Search lists webhooks by name, without their secrets.
func (s *Service) Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[View], error) {
	res, err := s.Repo.Search(ctx, query, page)
	if err != nil {
		return pagination.Result[View]{}, err
	}
	out := pagination.Result[View]{
		Total:      res.Total,
		Page:       res.Page,
		PerPage:    res.PerPage,
		TotalPages: res.TotalPages,
		HasNext:    res.HasNext,
		HasPrev:    res.HasPrev,
		Data:       make([]View, len(res.Data)),
	}
	for i := range res.Data {
		if out.Data[i], err = s.view(&res.Data[i]); err != nil {
			return pagination.Result[View]{}, err
		}
	}
	return out, nil
}
