// Package user is the administration of local accounts (Acessos):
// administrators create users, choose their profile, reset passwords and
// disable accounts. Usernames don't change once created.
package user

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

var (
	// ErrLastAdmin: the change would leave no enabled administrator.
	ErrLastAdmin = errors.New("the platform needs at least one enabled administrator")
	// ErrOwnAccount: administrators can't disable or demote themselves
	// (another administrator can).
	ErrOwnAccount = errors.New("you can't disable or change the profile of your own account")
)

// Service holds the account administration use cases.
type Service struct {
	Users    port.UserRepository
	Sessions port.SessionRepository
	Hasher   port.PasswordHasher
	Tx       port.TransactionRunner
	Audit    *audit.Recorder
	Now      func() time.Time
}

// List returns every account.
func (s *Service) List(ctx context.Context) ([]entity.User, error) { return s.Users.List(ctx) }

// CreateInput is a new account with its first password.
type CreateInput struct {
	Username, Name, Email, Profile, Password string
}

// Create adds an account.
func (s *Service) Create(ctx context.Context, in CreateInput) (*entity.User, error) {
	username := access.NormalizeUsername(in.Username)
	name, email := strings.TrimSpace(in.Name), strings.TrimSpace(in.Email)
	v := &errs.ValidationError{}
	access.ValidateUsername(v, "username", username)
	access.ValidateName(v, "name", name)
	access.ValidateEmail(v, "email", email)
	profile := checkProfile(v, in.Profile)
	access.ValidatePassword(v, "password", in.Password, username)
	if err := v.OrNil(); err != nil {
		return nil, err
	}
	h, err := s.Hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	u := &entity.User{Username: username, Name: name, Email: email, Profile: string(profile), PasswordHash: h,
		PasswordChangedAt: &now, CreatedAt: now, UpdatedAt: now}
	err = s.Users.Create(ctx, u)
	if errors.Is(err, errs.ErrConflict) {
		v.Add("username", "is taken")
		err = v
	}
	s.Audit.Record(ctx, "user.create", "user", idOf(u), username, err, string(profile))
	if err != nil {
		return nil, err
	}
	return u, nil
}

// UpdateInput is what an administrator changes on an account.
type UpdateInput struct {
	Name, Email, Profile string
	Disabled             bool
}

// Update changes an account's name, e-mail, profile and whether it is
// disabled. Disabling ends its sessions; a profile change applies at its
// next request. actorID is the administrator making the change.
func (s *Service) Update(ctx context.Context, actorID, id uint, in UpdateInput) (*entity.User, error) {
	name, email := strings.TrimSpace(in.Name), strings.TrimSpace(in.Email)
	v := &errs.ValidationError{}
	access.ValidateName(v, "name", name)
	access.ValidateEmail(v, "email", email)
	profile := checkProfile(v, in.Profile)
	if err := v.OrNil(); err != nil {
		return nil, err
	}
	var u *entity.User
	err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		var err error
		if u, err = s.Users.Get(ctx, id); err != nil {
			return err
		}
		losesAdmin := u.Profile == string(access.Admin) && !u.Disabled() && (profile != access.Admin || in.Disabled)
		if id == actorID && (string(profile) != u.Profile || in.Disabled) {
			return ErrOwnAccount
		}
		if losesAdmin {
			if err := s.Users.LockAdmins(ctx); err != nil { // one such change at a time: two can't each leave the other
				return err
			}
			n, err := s.Users.CountActiveAdmins(ctx)
			if err != nil {
				return err
			}
			if n <= 1 {
				return ErrLastAdmin
			}
		}
		now := s.Now()
		disabling := in.Disabled && !u.Disabled()
		switch {
		case disabling:
			u.DisabledAt = &now
		case !in.Disabled:
			u.DisabledAt = nil
		}
		u.Name, u.Email, u.Profile, u.UpdatedAt = name, email, string(profile), now
		if err := s.Users.Update(ctx, u); err != nil {
			return err
		}
		if disabling {
			return s.Sessions.DeleteByUser(ctx, u.ID, 0)
		}
		return nil
	})
	label := ""
	if u != nil {
		label = u.Username
	}
	s.Audit.Record(ctx, "user.update", "user", &id, label, err, string(profile))
	if err != nil {
		return nil, err
	}
	return u, nil
}

// ResetPassword gives an account a new password chosen by an
// administrator: it also unlocks the account and ends its sessions.
func (s *Service) ResetPassword(ctx context.Context, id uint, password string) error {
	u, err := s.Users.Get(ctx, id)
	if err != nil {
		return err
	}
	v := &errs.ValidationError{}
	access.ValidatePassword(v, "password", password, u.Username)
	if err := v.OrNil(); err != nil {
		return err
	}
	h, err := s.Hasher.Hash(password)
	if err != nil {
		return err
	}
	now := s.Now()
	u.PasswordHash, u.PasswordChangedAt, u.FailedLogins, u.LockedUntil, u.UpdatedAt = h, &now, 0, nil, now
	err = s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		if err := s.Users.Update(ctx, u); err != nil {
			return err
		}
		return s.Sessions.DeleteByUser(ctx, u.ID, 0)
	})
	s.Audit.Record(ctx, "user.password.reset", "user", &id, u.Username, err, "")
	return err
}

func checkProfile(v *errs.ValidationError, s string) access.Profile {
	p, ok := access.ParseProfile(s)
	if !ok {
		v.Add("profile", "must be viewer, operator or admin")
	}
	return p
}

func idOf(u *entity.User) *uint {
	if u == nil || u.ID == 0 {
		return nil
	}
	return &u.ID
}
