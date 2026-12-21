package user

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

// repo is a hand-written double of port.UserRepository over a map.
type repo struct {
	port.UserRepository
	rows map[uint]*entity.User
	next uint
}

func (r *repo) Create(_ context.Context, u *entity.User) error {
	for _, x := range r.rows {
		if x.Username == u.Username {
			return errs.ErrConflict
		}
	}
	r.next++
	u.ID = r.next
	cp := *u
	r.rows[u.ID] = &cp
	return nil
}

func (r *repo) Get(_ context.Context, id uint) (*entity.User, error) {
	if u, ok := r.rows[id]; ok {
		cp := *u
		return &cp, nil
	}
	return nil, errs.ErrNotFound
}

func (r *repo) Update(_ context.Context, u *entity.User) error {
	cp := *u
	r.rows[u.ID] = &cp
	return nil
}

func (*repo) LockAdmins(context.Context) error { return nil }

func (r *repo) CountActiveAdmins(context.Context) (int, error) {
	n := 0
	for _, u := range r.rows {
		if u.Profile == "admin" && u.DisabledAt == nil {
			n++
		}
	}
	return n, nil
}

// ended records whose sessions ended.
type ended struct {
	port.SessionRepository
	users []uint
}

func (e *ended) DeleteByUser(_ context.Context, userID, _ uint) error {
	e.users = append(e.users, userID)
	return nil
}

type hasher struct{}

func (hasher) Hash(p string) (string, error) { return "h:" + p, nil }
func (hasher) Verify(encoded, p string) bool { return encoded == "h:"+p }

type tx struct{}

func (tx) RunInTransaction(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type auditRepo struct{ port.AuditRepository }

func (auditRepo) Insert(context.Context, *entity.AuditEvent) error { return nil }

type nopLog struct{ port.Logger }

func newService(rows ...entity.User) (*Service, *repo, *ended) {
	r := &repo{rows: map[uint]*entity.User{}}
	for _, u := range rows {
		u := u
		r.rows[u.ID] = &u
		r.next = max(r.next, u.ID)
	}
	e := &ended{}
	return &Service{Users: r, Sessions: e, Hasher: hasher{}, Tx: tx{}, Now: time.Now,
		Audit: &audit.Recorder{Repo: auditRepo{}, Log: nopLog{}, Now: time.Now}}, r, e
}

func TestCreate_ValidatesAndNeverStoresThePassword(t *testing.T) {
	s, r, _ := newService()
	u, err := s.Create(context.Background(), CreateInput{Username: " Ana.Souza ", Name: "Ana", Profile: "viewer", Password: "uma senha longa"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "ana.souza" || r.rows[u.ID].PasswordHash != "h:uma senha longa" {
		t.Fatalf("stored %+v", r.rows[u.ID])
	}
	var v *errs.ValidationError
	_, err = s.Create(context.Background(), CreateInput{Username: "x y", Profile: "root", Email: "no-at", Password: "curta"})
	if !errors.As(err, &v) {
		t.Fatalf("invalid account: %v", err)
	}
	var fields []string
	for _, f := range v.Fields {
		fields = append(fields, f.Field)
	}
	for _, f := range []string{"username", "profile", "email", "password"} {
		if !slices.Contains(fields, f) {
			t.Errorf("%s not reported: %v", f, fields)
		}
	}
	if _, err := s.Create(context.Background(), CreateInput{Username: "ana.souza", Profile: "viewer", Password: "outra senha longa"}); !errors.As(err, &v) ||
		v.Fields[0].Field != "username" {
		t.Fatalf("taken username: %v", err)
	}
}

func TestUpdate_NobodyDemotesOrDisablesThemselves(t *testing.T) {
	s, _, _ := newService(entity.User{ID: 1, Username: "a", Profile: "admin"}, entity.User{ID: 2, Username: "b", Profile: "admin"})
	ctx := context.Background()
	for _, in := range []UpdateInput{{Profile: "viewer"}, {Profile: "admin", Disabled: true}} {
		if _, err := s.Update(ctx, 1, 1, in); !errors.Is(err, ErrOwnAccount) {
			t.Errorf("%+v: %v", in, err)
		}
	}
	if _, err := s.Update(ctx, 1, 1, UpdateInput{Name: "Novo nome", Profile: "admin"}); err != nil {
		t.Fatalf("one's own name: %v", err)
	}
}

func TestUpdate_TheLastEnabledAdministratorStays(t *testing.T) {
	// The actor is no longer an administrator (demoted by someone else meanwhile):
	// the target is then the last one.
	s, _, _ := newService(entity.User{ID: 1, Username: "a", Profile: "viewer"}, entity.User{ID: 2, Username: "b", Profile: "admin"})
	if _, err := s.Update(context.Background(), 1, 2, UpdateInput{Profile: "operator"}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote: %v", err)
	}
	if _, err := s.Update(context.Background(), 1, 2, UpdateInput{Profile: "admin", Disabled: true}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable: %v", err)
	}
}

func TestUpdate_DisablingEndsTheSessions(t *testing.T) {
	s, r, e := newService(entity.User{ID: 1, Username: "a", Profile: "admin"}, entity.User{ID: 2, Username: "b", Profile: "viewer"})
	if _, err := s.Update(context.Background(), 1, 2, UpdateInput{Profile: "viewer", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if r.rows[2].DisabledAt == nil || !slices.Equal(e.users, []uint{2}) {
		t.Fatalf("disabled %v, sessions ended for %v", r.rows[2].DisabledAt, e.users)
	}
	if _, err := s.Update(context.Background(), 1, 2, UpdateInput{Profile: "viewer"}); err != nil || r.rows[2].DisabledAt != nil {
		t.Fatalf("enable: %v", err)
	}
}

func TestResetPassword_UnlocksAndEndsTheSessions(t *testing.T) {
	until := time.Now().Add(time.Hour)
	s, r, e := newService(entity.User{ID: 2, Username: "b", Profile: "viewer", FailedLogins: 2, LockedUntil: &until})
	if err := s.ResetPassword(context.Background(), 2, "b"); err == nil {
		t.Fatal("a password equal to the username accepted")
	}
	if err := s.ResetPassword(context.Background(), 2, "nova senha comprida"); err != nil {
		t.Fatal(err)
	}
	u := r.rows[2]
	if u.PasswordHash != "h:nova senha comprida" || u.LockedUntil != nil || u.FailedLogins != 0 || !slices.Equal(e.users, []uint{2}) {
		t.Fatalf("after reset %+v, sessions ended for %v", u, e.users)
	}
}
