package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
)

func TestWebhooks_UniqueNameSearchUpdateAndDelete(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	repo := WebhookRepository{db}
	now := time.Now().UTC()
	hook := func(name, url string) *entity.Webhook {
		return &entity.Webhook{
			Name:           name,
			URL:            url,
			Enabled:        true,
			Secret:         []byte("enc"),
			Headers:        []byte("enc"),
			TimeoutSeconds: 10,
			MaxAttempts:    5,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
	}
	ops := hook("Ops chat", "https://chat.example.com/hook")
	for _, w := range []*entity.Webhook{ops, hook("Ticketing", "https://tickets.example.com/in")} {
		if err := repo.Create(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.Create(ctx, hook("OPS CHAT", "https://x.example.com")); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}

	res, err := repo.Search(ctx, "tickets.example", pagination.Page{
		Number:  1,
		PerPage: 20,
	})
	if err != nil || res.Total != 1 || res.Data[0].Name != "Ticketing" {
		t.Fatalf("search by URL: %+v %v", res, err)
	}

	ops.Enabled = false
	if err := repo.Update(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.GetByID(ctx, ops.ID); err != nil || got.Enabled || !bytes.Equal(got.Secret, []byte("enc")) {
		t.Fatalf("after update: %+v %v", got, err)
	}

	if err := repo.Delete(ctx, ops.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetByID(ctx, ops.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("deleted webhook still found: %v", err)
	}
	if err := repo.Delete(ctx, ops.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestPush_BrowserBelongsToLatestUserAndReplacedTokensGo(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	users := UserRepository{db}
	ana := &entity.User{
		Issuer:  "https://sso.test",
		Subject: "ana",
		Name:    "Ana",
		Roles:   entity.Roles{},
	}
	bruno := &entity.User{
		Issuer:  "https://sso.test",
		Subject: "bruno",
		Name:    "Bruno",
		Roles:   entity.Roles{},
	}
	for _, u := range []*entity.User{ana, bruno} {
		if err := users.Upsert(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	repo := PushRepository{db}
	now := time.Now().UTC().Truncate(time.Microsecond)
	sub := func(user uint, hash, label string) *entity.PushSubscription {
		return &entity.PushSubscription{
			UserID:    user,
			TokenHash: []byte(hash),
			Token:     []byte("enc-" + label),
			Label:     label,
			CreatedAt: now,
		}
	}
	laptop, phone := sub(ana.ID, "h-laptop", "Firefox"), sub(ana.ID, "h-phone", "Chrome")
	for _, s := range []*entity.PushSubscription{laptop, phone} {
		if err := repo.Save(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.RecordResult(ctx, laptop.ID, now, "HTTP 500"); err != nil {
		t.Fatal(err)
	}

	// Bruno signs in on Ana's laptop and enables push: the browser is his now.
	moved := sub(bruno.ID, "h-laptop", "Firefox (Bruno)")
	if err := repo.Save(ctx, moved); err != nil {
		t.Fatal(err)
	}
	if moved.ID != laptop.ID {
		t.Fatalf("same token got a new row: %d != %d", moved.ID, laptop.ID)
	}
	anas, err := repo.ListByUser(ctx, ana.ID)
	if err != nil || len(anas) != 1 || anas[0].ID != phone.ID {
		t.Fatalf("ana's devices: %+v %v", anas, err)
	}
	brunos, err := repo.ListByUser(ctx, bruno.ID)
	if err != nil || len(brunos) != 1 || brunos[0].Label != "Firefox (Bruno)" || brunos[0].LastFailureAt != nil || brunos[0].LastError != "" {
		t.Fatalf("bruno's devices: %+v %v", brunos, err)
	}

	if err := repo.RecordResult(ctx, phone.ID, now, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.GetByID(ctx, phone.ID); err != nil || got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(now) {
		t.Fatalf("success not recorded: %+v %v", got, err)
	}
	if err := repo.Delete(ctx, phone.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.Delete(ctx, phone.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	// A replaced token goes, but only the owner's: Ana can't remove Bruno's laptop by its hash.
	if err := repo.DeleteOwnedByHash(ctx, ana.ID, []byte("h-laptop")); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ListByUser(ctx, bruno.ID); err != nil || len(got) != 1 {
		t.Fatalf("another user's device removed: %+v %v", got, err)
	}
	if err := repo.DeleteOwnedByHash(ctx, bruno.ID, []byte("h-laptop")); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ListByUser(ctx, bruno.ID); err != nil || len(got) != 0 {
		t.Fatalf("replaced token kept: %+v %v", got, err)
	}
}
