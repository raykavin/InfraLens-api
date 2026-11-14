package rule

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// Limits of a rule (the cooldown and repeat bounds are also database
// checks).
const (
	maxName        = 100
	maxDescription = 500
	maxItems       = 100 // per filter list and per recipient list
	maxValue       = 200 // one Docker filter value
	MaxCooldown    = 86400
	MinRepeat      = 900
	MaxRepeat      = 604800
)

// Service holds the rule use cases.
type Service struct {
	Repo     port.NotificationRuleRepository
	Servers  port.ServerRepository
	Webhooks port.WebhookRepository
	Users    port.UserRepository
	Push     port.PushRepository
	// Mapping tells which users may receive alerts, from their SSO roles.
	Mapping access.Mapping
	Audit   *audit.Recorder
	Now     func() time.Time
}

// Input is what an administrator sets on a rule. Empty filter lists match
// everything; Docker filters (projects, services, containers) only match
// container alerts.
type Input struct {
	Name, Description            string
	Enabled                      bool
	Kinds                        []vo.AlertKind
	MinSeverity                  vo.Severity
	OnOpen, OnChange, OnRecovery bool
	ServerIDs                    []uint
	Tags                         []string
	ComposeProjects              []string
	Services                     []string
	Containers                   []string
	CooldownSeconds              int
	RepeatSeconds                int
	WebhookIDs, UserIDs          []uint
}

// check validates in and returns the rule it describes, lists normalized.
// Unknown servers, webhooks and users are validation errors.
func (s *Service) check(ctx context.Context, in Input) (entity.NotificationRule, error) {
	v := &errs.ValidationError{}
	r := entity.NotificationRule{
		Name:            strings.TrimSpace(in.Name),
		Description:     strings.TrimSpace(in.Description),
		Enabled:         in.Enabled,
		MinSeverity:     in.MinSeverity,
		OnOpen:          in.OnOpen,
		OnChange:        in.OnChange,
		OnRecovery:      in.OnRecovery,
		CooldownSeconds: in.CooldownSeconds,
		RepeatSeconds:   in.RepeatSeconds,
		Kinds:           entity.JSONList[vo.AlertKind]{},
	}
	text(v, "name", r.Name, true, maxName)
	text(v, "description", r.Description, false, maxDescription)
	for _, k := range in.Kinds {
		if !slices.Contains(notification.KnownKinds, k) {
			v.Add("kinds", "has an unknown alert kind")
			break
		}
		if !slices.Contains(r.Kinds, k) {
			r.Kinds = append(r.Kinds, k)
		}
	}
	if r.MinSeverity != vo.SeverityWarning && r.MinSeverity != vo.SeverityCritical {
		v.Add("min_severity", "must be warning or critical")
	}
	if !r.OnOpen && !r.OnChange && !r.OnRecovery {
		v.Add("on_open", "choose at least one transition")
	}
	if r.CooldownSeconds < 0 || r.CooldownSeconds > MaxCooldown {
		v.Add("cooldown_seconds", fmt.Sprintf("must be between 0 and %d", MaxCooldown))
	}
	if r.RepeatSeconds != 0 && (r.RepeatSeconds < MinRepeat || r.RepeatSeconds > MaxRepeat) {
		v.Add("repeat_seconds", fmt.Sprintf("must be 0 or between %d and %d", MinRepeat, MaxRepeat))
	}
	r.Tags = entity.JSONList[string](vo.NormalizeTags(in.Tags))
	if len(r.Tags) > maxItems {
		v.Add("tags", fmt.Sprintf("must have at most %d items", maxItems))
	}
	r.ComposeProjects = values(v, "compose_projects", in.ComposeProjects)
	r.Services = values(v, "services", in.Services)
	r.Containers = values(v, "containers", in.Containers)

	serverIDs, err := ids(ctx, v, "server_ids", in.ServerIDs, func(ctx context.Context, id uint) error {
		_, err := s.Servers.GetByID(ctx, id)
		return err
	})
	if err != nil {
		return r, err
	}
	r.ServerIDs = serverIDs
	if r.WebhookIDs, err = ids(ctx, v, "webhook_ids", in.WebhookIDs, func(ctx context.Context, id uint) error {
		_, err := s.Webhooks.GetByID(ctx, id)
		return err
	}); err != nil {
		return r, err
	}
	if r.UserIDs, err = ids(ctx, v, "user_ids", in.UserIDs, func(ctx context.Context, id uint) error {
		_, err := s.Users.Get(ctx, id)
		return err
	}); err != nil {
		return r, err
	}
	if r.Enabled && len(r.WebhookIDs)+len(r.UserIDs) == 0 {
		v.Add("webhook_ids", "an enabled rule needs at least one webhook or user")
	}
	return r, v.OrNil()
}

func text(v *errs.ValidationError, field, value string, required bool, max int) {
	switch {
	case required && value == "":
		v.Add(field, "is required")
	case utf8.RuneCountInString(value) > max:
		v.Add(field, "is too long")
	}
}

// values trims and deduplicates a Docker filter list.
func values(v *errs.ValidationError, field string, in []string) entity.JSONList[string] {
	out := entity.JSONList[string]{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		switch {
		case s == "" || slices.Contains(out, s):
			continue
		case utf8.RuneCountInString(s) > maxValue:
			v.Add(field, "has a value that is too long")
			return out
		}
		out = append(out, s)
	}
	if len(out) > maxItems {
		v.Add(field, fmt.Sprintf("must have at most %d items", maxItems))
	}
	return out
}

// ids deduplicates in and checks that each id exists; a lookup failure
// other than not found is returned as an error.
func ids(ctx context.Context, v *errs.ValidationError, field string, in []uint,
	exists func(context.Context, uint) error) ([]uint, error) {
	out := []uint{}
	if len(in) > maxItems {
		v.Add(field, fmt.Sprintf("must have at most %d items", maxItems))
		return out, nil
	}
	for _, id := range in {
		if slices.Contains(out, id) {
			continue
		}
		switch err := exists(ctx, id); {
		case errors.Is(err, errs.ErrNotFound):
			v.Add(field, "has an item that no longer exists")
			continue
		case err != nil:
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// detail summarizes a rule in the audit trail.
func detail(r entity.NotificationRule) string {
	state := "disabled"
	if r.Enabled {
		state = "enabled"
	}
	return fmt.Sprintf("%s; %d webhooks, %d users", state, len(r.WebhookIDs), len(r.UserIDs))
}

func actor(ctx context.Context) string {
	if a, ok := userctx.ActorFrom(ctx); ok {
		return a.Name
	}
	return ""
}
