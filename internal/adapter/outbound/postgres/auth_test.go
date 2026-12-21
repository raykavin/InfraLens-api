package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
)

func TestUsers_LocalAccountsLocksAndAdministrators(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	users := UserRepository{db}
	now := time.Now().UTC().Truncate(time.Microsecond)

	if found, err := users.AnyPassword(ctx); err != nil || found {
		t.Fatalf("no account has a password yet: %v %v", found, err)
	}
	ana := &entity.User{Username: "ana", Name: "Ana", Profile: "admin", PasswordHash: "$argon2id$x", CreatedAt: now, UpdatedAt: now}
	if err := users.Create(ctx, ana); err != nil || ana.ID == 0 {
		t.Fatalf("create: %v", err)
	}
	if err := users.Create(ctx, &entity.User{Username: "ana", Profile: "viewer", CreatedAt: now, UpdatedAt: now}); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("taken username: %v", err)
	}
	if err := users.Create(ctx, &entity.User{Username: "x", Profile: "root", CreatedAt: now, UpdatedAt: now}); err == nil {
		t.Fatal("an unknown profile stored")
	}
	if found, _ := users.AnyPassword(ctx); !found {
		t.Fatal("the first access is done once an account has a password")
	}

	until := now.Add(15 * time.Minute)
	if err := users.RecordFailure(ctx, ana.ID, 0, &until); err != nil {
		t.Fatal(err)
	}
	got, err := users.GetByUsername(ctx, "ana")
	if err != nil || got.LockedUntil == nil || !got.LockedUntil.Equal(until) {
		t.Fatalf("lock %+v %v", got, err)
	}
	if err := users.RecordLogin(ctx, ana.ID, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := users.Get(ctx, ana.ID); got.LockedUntil != nil || got.FailedLogins != 0 || got.LastLoginAt == nil {
		t.Fatalf("after a sign-in %+v", got)
	}
	if _, err := users.GetByUsername(ctx, "nobody"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("unknown username: %v", err)
	}

	bruno := &entity.User{Username: "bruno", Profile: "admin", CreatedAt: now, UpdatedAt: now}
	if err := users.Create(ctx, bruno); err != nil {
		t.Fatal(err)
	}
	if n, _ := users.CountActiveAdmins(ctx); n != 2 {
		t.Fatalf("%d active administrators", n)
	}
	bruno.DisabledAt = &now
	if err := users.Update(ctx, bruno); err != nil {
		t.Fatal(err)
	}
	if n, _ := users.CountActiveAdmins(ctx); n != 1 {
		t.Fatalf("a disabled administrator counted: %d", n)
	}
	err = db.RunInTransaction(ctx, func(ctx context.Context) error { return users.LockAdmins(ctx) })
	if err != nil {
		t.Fatalf("admins lock: %v", err)
	}
}

func TestSessions_EndAllButTheOneKept(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	u := &entity.User{Username: "carla", Profile: "viewer", CreatedAt: now, UpdatedAt: now}
	if err := (UserRepository{db}).Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	repo := SessionRepository{db}
	var ids []uint
	for _, h := range []string{"a", "b", "c"} {
		s := &entity.AuthSession{TokenHash: []byte(h), UserID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := repo.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID)
	}
	if err := repo.DeleteByUser(ctx, u.ID, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetByTokenHash(ctx, []byte("b")); err != nil {
		t.Fatalf("the kept session: %v", err)
	}
	if _, err := repo.GetByTokenHash(ctx, []byte("a")); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("another session survived: %v", err)
	}
	if err := repo.DeleteByUser(ctx, u.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetByTokenHash(ctx, []byte("b")); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("keep 0 ends them all: %v", err)
	}
}
