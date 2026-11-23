package http_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/platform"
)

type downProbe struct{}

func (downProbe) Probe(context.Context) port.HealthSnapshot { return port.HealthSnapshot{} }

type noTraffic struct{}

func (noTraffic) Snapshot(now time.Time, _ int) port.RequestStats {
	return port.RequestStats{
		Since:   now,
		Minutes: []port.RequestMinute{},
	}
}

type hourlyRetention struct{}

func (hourlyRetention) Current() ds.Snapshot {
	return ds.Snapshot{Values: ds.Values{Retention: ds.Retention{CleanupInterval: time.Hour}}}
}

// withPlatform serves the operations view of a platform whose database is
// down: the view must still answer, without querying it.
func withPlatform(h *handler.Handlers) {
	stopped := func() port.SchedulerStats { return port.SchedulerStats{} }
	h.Platform = &platform.Service{
		Health:      downProbe{},
		Requests:    noTraffic{},
		Settings:    hourlyRetention{},
		Collector:   stopped,
		Docker:      stopped,
		Retention:   func() *port.RetentionRun { return nil },
		Deliveries:  func() port.DeliveryActivity { return port.DeliveryActivity{} },
		KeyOps:      func() port.KeyOperationCounts { return port.KeyOperationCounts{} },
		Subscribers: func() int { return 0 },
		Version:     "1.0.0",
		StartedAt:   time.Now(),
		Now:         time.Now,
	}
}

func TestPlatformStatus_OperatorsOnly(t *testing.T) {
	r, _ := newRouter(t, withPlatform)
	if w, _ := doAs(t, r, "", "GET", "/api/v1/platform/status", "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", w.Code)
	}
	if w, _ := doAs(t, r, viewerSession, "GET", "/api/v1/platform/status", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", w.Code)
	}
	w, env := doAs(t, r, operatorSession, "GET", "/api/v1/platform/status", "", false)
	if w.Code != http.StatusOK {
		t.Fatalf("operator: %d %s", w.Code, w.Body)
	}
	var st struct {
		State    string `json:"state"`
		Problems []struct {
			Component string   `json:"component"`
			State     string   `json:"state"`
			Reasons   []string `json:"reasons"`
		} `json:"problems"`
		Database struct {
			State     string `json:"state"`
			Reachable bool   `json:"reachable"`
		} `json:"database"`
		Fleet struct {
			State   string   `json:"state"`
			Reasons []string `json:"reasons"`
			Servers *int     `json:"servers"`
		} `json:"fleet"`
		Requests struct {
			Reasons []string `json:"reasons"`
		} `json:"requests"`
		Notifications struct {
			ByStatus map[string]int `json:"by_status"`
		} `json:"notifications"`
	}
	if err := json.Unmarshal(env.Data, &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "unavailable" || st.Database.State != "unavailable" || st.Database.Reachable {
		t.Fatalf("status %+v", st)
	}
	if st.Fleet.State != "unknown" || st.Fleet.Servers != nil || st.Notifications.ByStatus != nil {
		t.Fatalf("parts read from a database that is down: %+v", st)
	}
	if st.Requests.Reasons == nil || len(st.Problems) == 0 || st.Problems[0].Reasons == nil {
		t.Fatalf("reasons must be lists, never null: %s", env.Data)
	}
}
