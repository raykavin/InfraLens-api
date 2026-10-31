package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/account"
)

func TestSettings_GlobalIsReplacedAndEmptyExceptionsAreRemoved(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	repo := SettingsRepository{db}
	if g, err := repo.Global(ctx); err != nil || len(g.Overrides) != 0 || !g.UpdatedAt.IsZero() {
		t.Fatalf("empty global: %+v %v", g, err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	for _, o := range []ds.Overrides{{"monitoring.collect_interval": 120}, {"alerts.cpu.warning": 70, "alerts.cpu.critical": 90}} {
		if err := repo.SaveGlobal(ctx, port.SettingsRecord{
			Overrides: o,
			UpdatedAt: at,
			UpdatedBy: "Ana",
		}); err != nil {
			t.Fatal(err)
		}
	}
	g, err := repo.Global(ctx)
	if err != nil || len(g.Overrides) != 2 || g.Overrides["alerts.cpu.warning"] != 70 || g.UpdatedBy != "Ana" || !g.UpdatedAt.Equal(at) {
		t.Fatalf("global: %+v %v", g, err)
	}

	a, b := seedServer(t, db, "web-01"), seedServer(t, db, "web-02")
	pair := ds.Overrides{"alerts.disk.warning": 70, "alerts.disk.critical": 85}
	for _, id := range []uint{a.ID, b.ID} {
		if err := repo.SaveServer(ctx, id, port.SettingsRecord{
			Overrides: pair,
			UpdatedAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SaveServer(ctx, b.ID, port.SettingsRecord{
		Overrides: ds.Overrides{},
		UpdatedAt: at,
	}); err != nil {
		t.Fatal(err)
	}
	all, err := repo.Servers(ctx)
	if err != nil || len(all) != 1 || all[a.ID].Overrides["alerts.disk.critical"] != 85 {
		t.Fatalf("servers: %+v %v", all, err)
	}
}

func TestPreferences_StoredPerUser(t *testing.T) {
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
	repo := PreferenceRepository{db}
	if p, at, err := repo.Get(ctx, ana.ID); err != nil || len(p) != 0 || !at.IsZero() {
		t.Fatalf("no preferences yet: %v %v %v", p, at, err)
	}
	now := time.Now().UTC()
	if err := repo.Save(ctx, ana.ID, port.Preferences{"theme": json.RawMessage(`"dark"`)}, now); err != nil {
		t.Fatal(err)
	}
	doc := port.Preferences{"theme": json.RawMessage(`"light"`), "overview.layout": json.RawMessage(`{"order":["cpu","memory"]}`)}
	if err := repo.Save(ctx, ana.ID, doc, now); err != nil {
		t.Fatal(err)
	}
	p, at, err := repo.Get(ctx, ana.ID)
	if err != nil || len(p) != 2 || string(p["theme"]) != `"light"` || at.IsZero() {
		t.Fatalf("ana: %s %v %v", p, at, err)
	}
	var layout struct{ Order []string }
	if err := json.Unmarshal(p["overview.layout"], &layout); err != nil || len(layout.Order) != 2 {
		t.Fatalf("layout round trip: %s %v", p["overview.layout"], err)
	}
	if other, _, err := repo.Get(ctx, bruno.ID); err != nil || len(other) != 0 {
		t.Fatalf("bruno: %v %v", other, err)
	}
}

// Tabs saving at the same time, the very first save included, all land:
// each merge runs on the locked row instead of a stale copy.
func TestPreferences_ConcurrentChangesMerge(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	u := &entity.User{
		Issuer:  "https://sso.test",
		Subject: "carla",
		Name:    "Carla",
		Roles:   entity.Roles{},
	}
	if err := (UserRepository{db}).Upsert(ctx, u); err != nil {
		t.Fatal(err)
	}
	svc := &account.Service{
		Repo: PreferenceRepository{db},
		Tx:   db,
		Now:  time.Now,
	}
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_, err := svc.UpdatePreferences(ctx, u.ID, port.Preferences{fmt.Sprintf("k%d", i): json.RawMessage(`true`)})
			results <- err
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if p, _, err := (PreferenceRepository{db}).Get(ctx, u.ID); err != nil || len(p) != 8 {
		t.Fatalf("lost updates: %d of 8 keys (%v)", len(p), err)
	}
}
