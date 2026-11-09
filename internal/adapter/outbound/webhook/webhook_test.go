package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/egress"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

var (
	loopback = egress.Client(notification.Policy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	at       = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
)

func TestSend_SignsWhatTheReceiverCanVerify(t *testing.T) {
	var got *http.Request
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, body = r, must(io.ReadAll(r.Body))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	payload := []byte(`{"version":1,"type":"test"}`)
	res := Sender{
		Client: loopback,
		Now:    func() time.Time { return at },
	}.Send(context.Background(), port.WebhookRequest{
		URL:        srv.URL,
		Secret:     []byte("s3cret"),
		Event:      "test",
		DeliveryID: "d-1",
		Body:       payload,
		Timeout:    time.Second,
		Headers:    map[string]string{"X-Team": "ops", HeaderSignature: "forged"},
	})
	if res.Outcome != port.SendAccepted || res.Status != http.StatusAccepted {
		t.Fatalf("result %+v", res)
	}
	if string(body) != string(payload) || got.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("body %q, content type %q", body, got.Header.Get("Content-Type"))
	}
	if got.Header.Get(HeaderEvent) != "test" || got.Header.Get(HeaderDelivery) != "d-1" || got.Header.Get(HeaderTimestamp) != "1796472000" {
		t.Fatalf("headers %v", got.Header)
	}
	if got.Header.Get("X-Team") != "ops" {
		t.Fatal("custom header missing")
	}
	// What a receiver does, following the documented contract.
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write([]byte(got.Header.Get(HeaderTimestamp) + "." + got.Header.Get(HeaderDelivery) + "."))
	mac.Write(body)
	if want := "v1=" + hex.EncodeToString(mac.Sum(nil)); got.Header.Get(HeaderSignature) != want {
		t.Fatalf("signature %q, want %q", got.Header.Get(HeaderSignature), want)
	}
}

func TestSend_TimesOut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	res := Sender{
		Client: loopback,
		Now:    time.Now,
	}.Send(context.Background(), port.WebhookRequest{
		URL:        srv.URL,
		Secret:     []byte("k"),
		Event:      "test",
		DeliveryID: "d-2",
		Body:       []byte(`{}`),
		Timeout:    50 * time.Millisecond,
	})
	if res.Outcome != port.SendFailed || res.Error != "timed out" {
		t.Fatalf("result %+v", res)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
