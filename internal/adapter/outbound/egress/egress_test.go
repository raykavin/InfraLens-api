package egress

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

var loopback = notification.Policy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}

func counting(status int, hits *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
	}))
}

func send(c *http.Client, url string) port.SendResult {
	resp, err := c.Post(url, "application/json", strings.NewReader(`{}`))
	return Result(resp, err, 0)
}

func TestClient_RefusesPrivateDestinationsUnlessAllowed(t *testing.T) {
	var hits atomic.Int32
	srv := counting(http.StatusNoContent, &hits)
	defer srv.Close()

	r := send(Client(notification.Policy{}), srv.URL)
	if r.Outcome != port.SendBlocked || hits.Load() != 0 {
		t.Fatalf("loopback reached without an allowlist: %+v, hits %d", r, hits.Load())
	}
	// A name that resolves to the loopback is refused the same way.
	if r := send(Client(notification.Policy{}), strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)); r.Outcome != port.SendBlocked {
		t.Fatalf("localhost not blocked: %+v", r)
	}

	if r := send(Client(loopback), srv.URL); r.Outcome != port.SendAccepted || r.Status != http.StatusNoContent {
		t.Fatalf("allowed network refused: %+v", r)
	}
}

func TestClient_DoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	target := counting(http.StatusOK, &hits)
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	r := send(Client(loopback), origin.URL)
	if r.Outcome != port.SendRejected || r.Status != http.StatusFound || hits.Load() != 0 {
		t.Fatalf("redirect followed or misclassified: %+v, target hits %d", r, hits.Load())
	}
}

func TestResult_KeepsTheURLOutOfErrors(t *testing.T) {
	// Port 1 on the loopback refuses connections.
	r := send(Client(loopback), "http://user:pass@127.0.0.1:1/hook?token=s3cret")
	if r.Outcome != port.SendFailed || r.Error != "connection refused" {
		t.Fatalf("unexpected result %+v", r)
	}
	for _, leak := range []string{"s3cret", "pass", "127.0.0.1"} {
		if strings.Contains(r.Error, leak) {
			t.Fatalf("error %q leaks %q", r.Error, leak)
		}
	}
}

func TestResult_ClassifiesStatuses(t *testing.T) {
	resp := func(status int, header, body string) *http.Response {
		h := http.Header{}
		if header != "" {
			h.Set("Retry-After", header)
		}
		return &http.Response{
			StatusCode: status,
			Header:     h,
			Body:       io.NopCloser(strings.NewReader(body)),
		}
	}
	cases := []struct {
		status        int
		retry         string
		outcome       port.SendOutcome
		gone          bool
		wantRetryWait time.Duration
	}{
		{http.StatusCreated, "", port.SendAccepted, false, 0},
		{http.StatusMovedPermanently, "", port.SendRejected, false, 0},
		{http.StatusBadRequest, "", port.SendRejected, false, 0},
		{http.StatusNotFound, "", port.SendRejected, true, 0},
		{http.StatusGone, "", port.SendRejected, true, 0},
		{http.StatusRequestTimeout, "", port.SendFailed, false, 0},
		{http.StatusTooManyRequests, "30", port.SendFailed, false, 30 * time.Second},
		{http.StatusServiceUnavailable, "999999", port.SendFailed, false, time.Hour},
		{http.StatusBadGateway, "", port.SendFailed, false, 0},
	}
	for _, c := range cases {
		r := Result(resp(c.status, c.retry, ""), nil, 0)
		if r.Outcome != c.outcome || r.Gone != c.gone || r.RetryAfter != c.wantRetryWait || r.Status != c.status {
			t.Errorf("status %d: got %+v", c.status, r)
		}
		if (r.Outcome == port.SendAccepted) != (r.Error == "") {
			t.Errorf("status %d: error %q", c.status, r.Error)
		}
	}

	r := Result(resp(http.StatusBadRequest, "", "bad\x00 \x1b[31mrequest\r\n"+strings.Repeat("x", 2000)), nil, 0)
	if strings.ContainsAny(r.Response, "\x00\x1b\r") || len(r.Response) > excerptLen || !strings.HasPrefix(r.Response, "bad [31mrequest\n") {
		t.Fatalf("excerpt not sanitized: %q", r.Response)
	}
}
