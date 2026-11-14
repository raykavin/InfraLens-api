package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

func seedWebhook(t *testing.T, db *DB, name string) *entity.Webhook {
	t.Helper()
	w := &entity.Webhook{
		Name:           name,
		URL:            "https://hooks.example.com/" + name,
		Enabled:        true,
		Secret:         []byte("s"),
		Headers:        []byte("h"),
		TimeoutSeconds: 5,
		MaxAttempts:    3,
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	if err := (WebhookRepository{db}).Create(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	return w
}

func seedUser(t *testing.T, db *DB, subject string) *entity.User {
	t.Helper()
	u := &entity.User{
		Issuer:  "https://sso.test",
		Subject: subject,
		Name:    subject,
		Roles:   entity.Roles{},
	}
	if err := (UserRepository{db}).Upsert(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRules_KeepManyWebhooksAndUsersAndReplaceThem(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	repo := NotificationRuleRepository{db}
	w1, w2, w3 := seedWebhook(t, db, "chat"), seedWebhook(t, db, "pager"), seedWebhook(t, db, "tickets")
	ana, bruno := seedUser(t, db, "ana-rules"), seedUser(t, db, "bruno-rules")
	now := time.Now().UTC()
	r := &entity.NotificationRule{
		Name:        "Production",
		Description: "plantão",
		Enabled:     true,
		Kinds:       entity.JSONList[vo.AlertKind]{vo.AlertCPU},
		MinSeverity: vo.SeverityWarning,
		OnOpen:      true,
		ServerIDs:   entity.JSONList[uint]{7},
		Tags:        entity.JSONList[string]{"prod"},
		CreatedAt:   now,
		UpdatedAt:   now,
		WebhookIDs:  []uint{w1.ID, w2.ID},
		UserIDs:     []uint{ana.ID, bruno.ID},
	}
	if err := repo.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByID(ctx, r.ID)
	if err != nil || !slices.Equal(got.WebhookIDs, []uint{w1.ID, w2.ID}) || !slices.Equal(got.UserIDs, []uint{ana.ID, bruno.ID}) ||
		got.Kinds[0] != vo.AlertCPU || got.ServerIDs[0] != 7 || len(got.Services) != 0 {
		t.Fatalf("created: %v %+v", err, got)
	}

	if err := repo.Create(ctx, &entity.NotificationRule{
		Name:        "PRODUCTION",
		MinSeverity: vo.SeverityWarning,
		OnOpen:      true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}

	got.WebhookIDs, got.UserIDs = []uint{w3.ID}, []uint{bruno.ID}
	if err := repo.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	disabled := &entity.NotificationRule{
		Name:        "Rascunho",
		MinSeverity: vo.SeverityCritical,
		OnOpen:      true,
		CreatedAt:   now,
		UpdatedAt:   now,
		WebhookIDs:  []uint{w1.ID},
	}
	if err := repo.Create(ctx, disabled); err != nil {
		t.Fatal(err)
	}
	enabled, err := repo.ListEnabled(ctx)
	if err != nil || len(enabled) != 1 || !slices.Equal(enabled[0].WebhookIDs, []uint{w3.ID}) ||
		!slices.Equal(enabled[0].UserIDs, []uint{bruno.ID}) {
		t.Fatalf("enabled after update: %v %+v", err, enabled)
	}
	res, err := repo.Search(ctx, "plant", pagination.Page{})
	if err != nil || res.Total != 1 || res.Data[0].ID != r.ID || len(res.Data[0].WebhookIDs) != 1 {
		t.Fatalf("search: %v %+v", err, res)
	}

	// Deleting a webhook removes it from the rules that used it.
	if err := (WebhookRepository{db}).Delete(ctx, w3.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ = repo.GetByID(ctx, r.ID); len(got.WebhookIDs) != 0 || len(got.UserIDs) != 1 {
		t.Fatalf("after webhook delete: %+v", got)
	}
	if err := repo.Delete(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.Delete(ctx, r.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestDeliveries_OutboxKeysLeasesAndRetention(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	srv := seedServer(t, db, "web-01")
	alerts := AlertRepository{db}
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	a := &entity.Alert{
		ServerID:   srv.ID,
		Kind:       vo.AlertCPU,
		Severity:   vo.SeverityWarning,
		Status:     entity.AlertOpen,
		OpenedAt:   t0,
		LastSeenAt: t0,
	}
	if err := alerts.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	ev := &entity.AlertEvent{
		AlertID:    a.ID,
		Event:      entity.AlertEventOpened,
		Severity:   vo.SeverityWarning,
		OccurredAt: t0,
	}
	if err := alerts.AddEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	repo := DeliveryRepository{db}

	// The event was queued with it.
	err := db.RunInTransaction(ctx, func(ctx context.Context) error {
		items, err := repo.ClaimOutbox(ctx, 10)
		if err != nil || len(items) != 1 || items[0].AlertEventID != ev.ID {
			t.Fatalf("outbox: %v %+v", err, items)
		}
		return repo.DeleteOutbox(ctx, []uint64{items[0].ID})
	})
	if err != nil {
		t.Fatal(err)
	}

	w := seedWebhook(t, db, "chat")
	delivery := func(key, public string) entity.NotificationDelivery {
		return entity.NotificationDelivery{
			DeliveryKey:  key,
			PublicID:     public,
			EventType:    "alert.opened",
			AlertID:      &a.ID,
			AlertEventID: &ev.ID,
			ServerID:     &srv.ID,
			Kind:         vo.AlertCPU,
			Rules: entity.JSONList[entity.RuleRef]{{
				ID:   9,
				Name: "Prod",
			}},
			Channel:       entity.ChannelWebhook,
			Target:        "webhook:1",
			WebhookID:     &w.ID,
			Destination:   "chat",
			Payload:       []byte(`{}`),
			Status:        entity.DeliveryPending,
			MaxAttempts:   3,
			NextAttemptAt: t0,
			CreatedAt:     t0,
			UpdatedAt:     t0,
		}
	}
	n, err := repo.Insert(ctx, []entity.NotificationDelivery{delivery("event:1|webhook:1", "p1")})
	if err != nil || n != 1 {
		t.Fatalf("insert: %d %v", n, err)
	}
	// The same event and destination again: nothing new.
	if n, err = repo.Insert(ctx, []entity.NotificationDelivery{delivery("event:1|webhook:1", "p2")}); err != nil || n != 0 {
		t.Fatalf("duplicate insert: %d %v", n, err)
	}
	if recent, err := repo.RecentForRule(ctx, 9, srv.ID, vo.AlertCPU, "", t0.Add(-time.Minute)); err != nil || !recent {
		t.Fatalf("recent for rule 9: %v %v", recent, err)
	}
	if recent, _ := repo.RecentForRule(ctx, 10, srv.ID, vo.AlertCPU, "", t0.Add(-time.Minute)); recent {
		t.Fatal("rule 10 never sent it")
	}
	if c, err := repo.CountForTarget(ctx, "webhook:1", t0, t0.Add(time.Minute)); err != nil || c != 1 {
		t.Fatalf("count: %d %v", c, err)
	}
	if targets, err := repo.NotifiedTargets(ctx, a.ID); err != nil || !slices.Equal(targets, []string{"webhook:1"}) {
		t.Fatalf("notified: %v %v", targets, err)
	}
	if due, err := repo.ReminderCandidates(ctx, 9, t0); err != nil || len(due) != 1 || !due[0].Last.Equal(t0) {
		t.Fatalf("reminders: %v %+v", err, due)
	}

	// A claim holds the delivery until its lease ends; a process that died
	// mid-attempt leaves it to be claimed again, as another attempt.
	claimed, err := repo.ClaimDue(ctx, t0, t0.Add(time.Minute), 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 || claimed[0].Status != entity.DeliveryProcessing {
		t.Fatalf("claim: %v %+v", err, claimed)
	}
	if again, _ := repo.ClaimDue(ctx, t0.Add(30*time.Second), t0.Add(2*time.Minute), 10); len(again) != 0 {
		t.Fatalf("claimed while leased: %+v", again)
	}
	claimed, err = repo.ClaimDue(ctx, t0.Add(2*time.Minute), t0.Add(3*time.Minute), 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 2 {
		t.Fatalf("reclaim after the lease: %v %+v", err, claimed)
	}
	d := claimed[0]
	done := t0.Add(2 * time.Minute)
	d.Status, d.LeaseUntil, d.LastStatus, d.UpdatedAt, d.CompletedAt = entity.DeliveryAccepted, nil, 204, done, &done
	if err := repo.Finish(ctx, &d, &entity.NotificationAttempt{
		DeliveryID: d.ID,
		Number:     2,
		StartedAt:  done,
		Outcome:    string(port.SendAccepted),
		Status:     204,
	}); err != nil {
		t.Fatal(err)
	}
	detail, err := repo.GetByID(ctx, d.ID)
	attempts, _ := repo.Attempts(ctx, d.ID)
	if err != nil || detail.Status != entity.DeliveryAccepted || detail.LeaseUntil != nil || len(attempts) != 1 {
		t.Fatalf("finished: %v %+v %+v", err, detail, attempts)
	}

	pending := delivery("event:2|webhook:1", "p3")
	if _, err := repo.Insert(ctx, []entity.NotificationDelivery{pending}); err != nil {
		t.Fatal(err)
	}
	res, err := repo.Search(ctx, port.DeliveryFilter{
		Query:  "prod",
		Status: entity.DeliveryAccepted,
	}, pagination.Page{})
	if err != nil || res.Total != 1 || res.Data[0].ID != d.ID || res.Data[0].Payload != nil {
		t.Fatalf("search: %v %+v", err, res)
	}
	// Retention removes finished deliveries with their attempts, never pending
	// ones, and keeps those of an alert still open (they route its recovery).
	if removed, err := repo.DeleteFinishedBefore(ctx, t0.Add(time.Hour)); err != nil || removed != 0 {
		t.Fatalf("retention while the alert is open: %d %v", removed, err)
	}
	a.Status = entity.AlertResolved
	if err := alerts.Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	if removed, err := repo.DeleteFinishedBefore(ctx, t0.Add(time.Hour)); err != nil || removed != 1 {
		t.Fatalf("retention: %d %v", removed, err)
	}
	if res, _ = repo.Search(ctx, port.DeliveryFilter{}, pagination.Page{}); res.Total != 1 || res.Data[0].Status != entity.DeliveryPending {
		t.Fatalf("after retention: %+v", res)
	}
}
