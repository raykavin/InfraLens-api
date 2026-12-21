package rule

import (
	"context"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// Recipient is an account as rule recipients are chosen. Alerts and
// Containers come from the user's profile, and a disabled account has
// neither: users only receive notifications about what they may see.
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
		profile, _ := access.ParseProfile(u.Profile)
		alerts := !u.Disabled() && profile.Grants(access.AlertsRead)
		out = append(out, Recipient{
			User:       u,
			Alerts:     alerts,
			Containers: alerts && profile.Grants(access.ContainersRead),
			Devices:    len(subs),
		})
	}
	return out, nil
}
