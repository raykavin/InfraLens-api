package push

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Status is what a browser needs to enable push (nil Web: push is off) and
// the user's devices.
type Status struct {
	Web     *WebConfig
	Devices []entity.PushSubscription
}

// Status returns the Firebase web configuration and the user's push
// devices, oldest first.
func (s *Service) Status(ctx context.Context, userID uint) (Status, error) {
	list, err := s.Repo.ListByUser(ctx, userID)
	st := Status{Devices: list}
	if s.Enabled() {
		st.Web = s.Web
	}
	return st, err
}
