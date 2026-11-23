package http_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	api "github.com/raykavin/infra-lens/internal/adapter/inbound/http"
)

func TestRequestMetrics_CountsMinutesErrorsAndLatency(t *testing.T) {
	base := time.Date(2026, 12, 11, 12, 0, 30, 0, time.UTC)
	m := api.NewRequestMetrics(func() time.Time { return base })
	for range 18 {
		m.Record(base, 8*time.Millisecond, http.StatusOK)
	}
	m.Record(base, 30*time.Millisecond, http.StatusNotFound)
	m.Record(base, 3*time.Second, http.StatusBadGateway)
	m.Record(base.Add(-2*time.Minute), time.Millisecond, http.StatusOK)
	m.Record(base.Add(-90*time.Minute), time.Millisecond, http.StatusOK) // older than the hour kept

	st := m.Snapshot(base, 5)
	if len(st.Minutes) != 60 || !st.Since.Equal(base) {
		t.Fatalf("minutes %d since %v", len(st.Minutes), st.Since)
	}
	now := st.Minutes[59]
	if !now.At.Equal(base.Truncate(time.Minute)) || now.Requests != 20 || now.ClientErrors != 1 || now.ServerErrors != 1 {
		t.Fatalf("current minute %+v", now)
	}
	// The 19th of 20 requests (30ms) is in the bucket up to 50ms.
	if now.P95 != 50*time.Millisecond {
		t.Fatalf("p95 %v", now.P95)
	}
	if st.Minutes[57].Requests != 1 || st.Minutes[58].Requests != 0 {
		t.Fatalf("earlier minutes %+v %+v", st.Minutes[57], st.Minutes[58])
	}
	if w := st.Window; w.Requests != 21 || w.ServerErrors != 1 || !w.At.Equal(base.Truncate(time.Minute).Add(-4*time.Minute)) {
		t.Fatalf("window %+v", w)
	}

	// A minute later the bucket of the same slot an hour ago is not reused.
	later := m.Snapshot(base.Add(time.Hour), 5)
	if later.Window.Requests != 0 || later.Minutes[59].Requests != 0 {
		t.Fatalf("stale buckets reported: %+v", later.Window)
	}
}

func TestRequestMetrics_P95NeverAboveTheSlowestRequest(t *testing.T) {
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	m := api.NewRequestMetrics(func() time.Time { return at })
	m.Record(at, 120*time.Millisecond, http.StatusOK) // in the 250ms bucket
	if p := m.Snapshot(at, 1).Window.P95; p != 120*time.Millisecond {
		t.Fatalf("p95 %v", p)
	}
	m.Record(at, 30*time.Second, http.StatusOK) // beyond the last bound
	if p := m.Snapshot(at, 1).Window.P95; p != 30*time.Second {
		t.Fatalf("p95 beyond the bounds %v", p)
	}
}

func TestRequestMetrics_MiddlewareLeavesTheLiveStreamOut(t *testing.T) {
	gin.SetMode(gin.TestMode)
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	m := api.NewRequestMetrics(func() time.Time { return at })
	r := gin.New()
	g := r.Group("/api/v1", m.Middleware())
	g.GET("/events", func(c *gin.Context) { c.Status(http.StatusOK) })
	g.GET("/servers/:id", func(c *gin.Context) { c.Status(http.StatusInternalServerError) })
	for _, path := range []string{"/api/v1/events", "/api/v1/servers/7", "/api/v1/missing"} {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	w := m.Snapshot(at, 1).Window
	if w.Requests != 1 || w.ServerErrors != 1 {
		t.Fatalf("window %+v", w) // the unmatched route is not in the group
	}
}
