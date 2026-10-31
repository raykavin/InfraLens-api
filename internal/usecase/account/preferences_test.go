package account

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

type memRepo struct{ docs map[uint]port.Preferences }

func (r *memRepo) Get(_ context.Context, userID uint) (port.Preferences, time.Time, error) {
	if d, ok := r.docs[userID]; ok {
		return maps.Clone(d), time.Now(), nil
	}
	return port.Preferences{}, time.Time{}, nil
}

func (r *memRepo) GetForUpdate(ctx context.Context, userID uint) (port.Preferences, time.Time, error) {
	return r.Get(ctx, userID)
}

func (r *memRepo) Save(_ context.Context, userID uint, p port.Preferences, _ time.Time) error {
	r.docs[userID] = maps.Clone(p)
	return nil
}

type tx struct{}

func (tx) RunInTransaction(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

func newService() (*Service, *memRepo) {
	repo := &memRepo{docs: map[uint]port.Preferences{}}
	return &Service{
		Repo: repo,
		Tx:   tx{},
		Now:  time.Now,
	}, repo
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

func TestUpdatePreferences_MergesKeysAndNullRemoves(t *testing.T) {
	s, _ := newService()
	ctx := context.Background()
	if _, err := s.UpdatePreferences(ctx, 1, port.Preferences{"theme": raw(`"dark"`), "overview.view": raw(`"grid"`)}); err != nil {
		t.Fatal(err)
	}
	p, err := s.UpdatePreferences(ctx, 1, port.Preferences{"theme": raw("null"), "charts.period": raw(`"24h"`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Values) != 2 || p.Values["theme"] != nil || string(p.Values["overview.view"]) != `"grid"` || p.UpdatedAt == nil {
		t.Fatalf("%+v", p)
	}
	if other, _ := s.Preferences(ctx, 2); len(other.Values) != 0 {
		t.Fatalf("user 2 sees %v", other.Values)
	}
}

func TestUpdatePreferences_EnforcesLimitsWithoutSavingPartially(t *testing.T) {
	s, repo := newService()
	ctx := context.Background()
	big := raw(`"` + strings.Repeat("x", maxValueSize) + `"`)
	many := port.Preferences{}
	for i := range maxKeys + 1 {
		many[fmt.Sprintf("k%d", i)] = raw("1")
	}
	huge := port.Preferences{}
	for i := range 5 {
		huge[fmt.Sprintf("h%d", i)] = raw(`"` + strings.Repeat("x", 15<<10) + `"`)
	}
	cases := []struct {
		name  string
		patch port.Preferences
		field string
	}{
		{"empty", port.Preferences{}, "values"},
		{"invalid key", port.Preferences{"Bad Key": raw("1")}, "values"},
		{"value too large", port.Preferences{"big": big}, "values.big"},
		{"too many keys", many, "values"},
		{"document too large", huge, "values"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.UpdatePreferences(ctx, 1, tc.patch)
			var verr *errs.ValidationError
			if !errors.As(err, &verr) || verr.Fields[0].Field != tc.field {
				t.Fatalf("err %v", err)
			}
			if len(repo.docs) != 0 {
				t.Fatal("rejected preferences were saved")
			}
		})
	}
}
