package delivery

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Detail is a delivery with its payload and attempts.
type Detail struct {
	Delivery entity.NotificationDelivery
	Attempts []entity.NotificationAttempt
}

// GetByID returns a delivery with its attempts, oldest first.
func (s *Service) GetByID(ctx context.Context, id uint64) (Detail, error) {
	d, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	attempts, err := s.Repo.Attempts(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	return Detail{
		Delivery: *d,
		Attempts: attempts,
	}, nil
}
