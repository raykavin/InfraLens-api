package rule

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Recipient is a user known to the platform (signed in at least once) as
// rule recipients are chosen. Alerts and Containers come from the SSO
// roles of the user's last sign-in or session revalidation: users only
// receive notifications about what they may see.
type Recipient struct {
	User       entity.User
	Alerts     bool // may receive host alerts (alerts:read)
	Containers bool // may also receive container alerts (containers:read)
	Devices    int  // browsers where the user enabled push
}

// Recipients lists the users rules can notify.
func (s *Service) Recipients(ctx context.Context) ([]Recipient, error) {
	users, err := s.Users.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Recipient, 0, len(users))
	for _, u := range users {
		subs, err := s.Push.ListByUser(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		alerts := s.Mapping.Allows(u.Roles, access.AlertsRead)
		out = append(out, Recipient{
			User:       u,
			Alerts:     alerts,
			Containers: alerts && s.Mapping.Allows(u.Roles, access.ContainersRead),
			Devices:    len(subs),
		})
	}
	return out, nil
}
