package fcm

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

const deviceToken = "dQw4w9WgXcQ:APA91bFAKE-TOKEN_value"

func serviceAccountJSON(t *testing.T, project string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": project, "private_key_id": "kid-1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: der,
		})),
		"client_email": "push@" + project + ".iam.gserviceaccount.com",
	})
	return b
}

// fakeGoogle answers the token endpoint and the send endpoint; reply decides each send's answer.
type fakeGoogle struct {
	tokens atomic.Int32
	sent   []map[string]any
	reply  func() (int, string, http.Header)
}

func (g *fakeGoogle) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			g.tokens.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"access-1","token_type":"Bearer","expires_in":3600}`)
		case "/v1/projects/infra-push/messages:send":
			if r.Header.Get("Authorization") != "Bearer access-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			g.sent = append(g.sent, m)
			status, body, h := http.StatusOK, `{"name":"projects/infra-push/messages/1"}`, http.Header{}
			if g.reply != nil {
				status, body, h = g.reply()
			}
			for k, v := range h {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newSender(t *testing.T, g *fakeGoogle) *Sender {
	t.Helper()
	srv := g.server(t)
	s, err := New(Config{
		Credentials: serviceAccountJSON(t, "infra-push"),
		HTTPClient:  srv.Client(),
		Endpoint:    srv.URL,
		TokenURL:    srv.URL + "/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var notice = port.PushMessage{
	Data:    map[string]string{"title": "infra-lens · alerta crítico", "alert_id": "12"},
	TTL:     time.Hour,
	Urgency: "high",
	Topic:   "alert-12",
}

func TestSend_PostsADataOnlyMessageWithACachedAccessToken(t *testing.T) {
	g := &fakeGoogle{}
	s := newSender(t, g)
	for range 2 {
		if r := s.Send(t.Context(), deviceToken, notice); r.Outcome != port.SendAccepted {
			t.Fatalf("send %+v", r)
		}
	}
	if n := g.tokens.Load(); n != 1 {
		t.Fatalf("access token fetched %d times for two sends", n)
	}
	msg := g.sent[0]["message"].(map[string]any)
	if msg["token"] != deviceToken || msg["notification"] != nil {
		t.Fatalf("message %v", msg)
	}
	if data := msg["data"].(map[string]any); data["alert_id"] != "12" || data["title"] != "infra-lens · alerta crítico" {
		t.Fatalf("data %v", data)
	}
	h := msg["webpush"].(map[string]any)["headers"].(map[string]any)
	if h["TTL"] != "3600" || h["Urgency"] != "high" || h["Topic"] != "alert-12" {
		t.Fatalf("webpush headers %v", h)
	}
}

func TestSend_ClassifiesFCMAnswersWithoutLeakingTheToken(t *testing.T) {
	answer := func(status int, body string, h http.Header) func() (int, string, http.Header) {
		return func() (int, string, http.Header) { return status, body, h }
	}
	for name, tc := range map[string]struct {
		reply   func() (int, string, http.Header)
		outcome port.SendOutcome
		gone    bool
		retry   time.Duration
	}{
		"unregistered": {answer(404, `{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}`, nil),
			port.SendRejected, true, 0},
		"bad token": {answer(400, `{"error":{"status":"INVALID_ARGUMENT","message":"The registration token is not a valid FCM registration token `+deviceToken+`"}}`, nil),
			port.SendRejected, true, 0},
		"bad message": {answer(400, `{"error":{"status":"INVALID_ARGUMENT","message":"Invalid value at 'message.data'"}}`, nil),
			port.SendRejected, false, 0},
		"quota": {answer(429, `{"error":{"status":"RESOURCE_EXHAUSTED","details":[{"errorCode":"QUOTA_EXCEEDED"}]}}`, http.Header{"Retry-After": {"30"}}),
			port.SendFailed, false, 30 * time.Second},
		"unavailable": {answer(503, `{"error":{"status":"UNAVAILABLE"}}`, nil), port.SendFailed, false, 0},
	} {
		g := &fakeGoogle{reply: tc.reply}
		r := newSender(t, g).Send(t.Context(), deviceToken, notice)
		if r.Outcome != tc.outcome || r.Gone != tc.gone || r.RetryAfter != tc.retry {
			t.Errorf("%s: %+v", name, r)
		}
		if strings.Contains(r.Error+r.Response, deviceToken) {
			t.Errorf("%s: the token leaked: %q %q", name, r.Error, r.Response)
		}
	}
}

func TestSend_RefusedServiceAccountIsRetriedLater(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	}))
	defer srv.Close()
	s, err := New(Config{
		Credentials: serviceAccountJSON(t, "infra-push"),
		HTTPClient:  srv.Client(),
		Endpoint:    srv.URL,
		TokenURL:    srv.URL + "/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	r := s.Send(t.Context(), deviceToken, notice)
	if r.Outcome != port.SendFailed || !strings.Contains(r.Error, "service account") || strings.Contains(r.Error, "invalid_grant") {
		t.Fatalf("result %+v", r)
	}
}

func TestNew_ChecksTheServiceAccount(t *testing.T) {
	good := serviceAccountJSON(t, "infra-push")
	if _, err := New(Config{
		Credentials: good,
		ProjectID:   "another",
	}); !errors.Is(err, ErrProjectMismatch) {
		t.Fatalf("project mismatch: %v", err)
	}
	for name, creds := range map[string][]byte{
		"not json":    []byte("nope"),
		"not account": []byte(`{"type":"authorized_user"}`),
		"bad key":     []byte(`{"type":"service_account","client_email":"a@b","private_key":"x","project_id":"p"}`),
	} {
		if _, err := New(Config{Credentials: creds}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(Config{Credentials: good}); err != nil {
		t.Fatalf("valid account: %v", err)
	}
}

func TestSend_EmptyTokenIsGone(t *testing.T) {
	s := newSender(t, &fakeGoogle{})
	if r := s.Send(t.Context(), "", notice); r.Outcome != port.SendRejected || !r.Gone {
		t.Fatalf("result %+v", r)
	}
}
