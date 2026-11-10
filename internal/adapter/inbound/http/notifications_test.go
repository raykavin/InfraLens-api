package http_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/push"
	"github.com/raykavin/infra-lens/internal/usecase/webhook"
)

type hookRepo struct {
	mu   sync.Mutex
	rows map[uint]entity.Webhook
	next uint
}

func (r *hookRepo) Create(_ context.Context, w *entity.Webhook) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.rows {
		if strings.EqualFold(x.Name, w.Name) {
			return errs.ErrConflict
		}
	}
	r.next++
	w.ID = r.next
	r.rows[w.ID] = *w
	return nil
}

func (r *hookRepo) Update(_ context.Context, w *entity.Webhook) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[w.ID] = *w
	return nil
}

func (r *hookRepo) GetByID(_ context.Context, id uint) (*entity.Webhook, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.rows[id]
	if !ok {
		return nil, errs.ErrNotFound
	}
	return &w, nil
}

func (r *hookRepo) Search(context.Context, string, pagination.Page) (pagination.Result[entity.Webhook], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var list []entity.Webhook
	for _, w := range r.rows {
		list = append(list, w)
	}
	return pagination.Result[entity.Webhook]{
		Data:       list,
		Total:      len(list),
		Page:       1,
		PerPage:    20,
		TotalPages: 1,
	}, nil
}

func (r *hookRepo) Delete(_ context.Context, id uint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[id]; !ok {
		return errs.ErrNotFound
	}
	delete(r.rows, id)
	return nil
}

type pushRepo struct {
	mu   sync.Mutex
	rows map[uint]entity.PushSubscription
	next uint
}

func (r *pushRepo) Save(_ context.Context, s *entity.PushSubscription) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, x := range r.rows {
		if bytes.Equal(x.TokenHash, s.TokenHash) {
			s.ID = id
			r.rows[id] = *s
			return nil
		}
	}
	r.next++
	s.ID = r.next
	r.rows[s.ID] = *s
	return nil
}

func (r *pushRepo) ListByUser(_ context.Context, userID uint) ([]entity.PushSubscription, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []entity.PushSubscription
	for _, s := range r.rows {
		if s.UserID == userID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (r *pushRepo) GetByID(_ context.Context, id uint) (*entity.PushSubscription, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.rows[id]
	if !ok {
		return nil, errs.ErrNotFound
	}
	return &s, nil
}

func (r *pushRepo) Delete(_ context.Context, id uint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rows, id)
	return nil
}

func (r *pushRepo) RecordResult(context.Context, uint, time.Time, string) error { return nil }

func (r *pushRepo) DeleteOwnedByHash(_ context.Context, userID uint, hash []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, x := range r.rows {
		if x.UserID == userID && bytes.Equal(x.TokenHash, hash) {
			delete(r.rows, id)
		}
	}
	return nil
}

// Senders that accept everything without any network: tests never reach a
// real webhook or push service.
type webhookOK struct{}

func (webhookOK) Send(context.Context, port.WebhookRequest) port.SendResult {
	return port.SendResult{
		Outcome: port.SendAccepted,
		Status:  http.StatusNoContent,
	}
}

type pushOK struct{}

func (pushOK) Send(context.Context, string, port.PushMessage) port.SendResult {
	return port.SendResult{
		Outcome: port.SendAccepted,
		Status:  http.StatusOK,
	}
}

func notificationRouter(t *testing.T) *gin.Engine {
	t.Helper()
	r, _ := newRouter(t, func(h *handler.Handlers) {
		rec := &audit.Recorder{
			Repo: auditRepo{},
			Log:  nopLogger{},
			Now:  time.Now,
		}
		h.Webhooks = &webhook.Service{
			Repo:     &hookRepo{rows: map[uint]entity.Webhook{}},
			Enc:      enc{},
			Sender:   webhookOK{},
			Settings: h.Settings,
			Audit:    rec,
			Now:      time.Now,
		}
		h.Push = &push.Service{
			Repo:   &pushRepo{rows: map[uint]entity.PushSubscription{}},
			Enc:    enc{},
			Sender: pushOK{},
			Web:    &webApp,
			Audit:  rec,
			Now:    time.Now,
		}
	})
	return r
}

// webApp is the public Firebase web app configuration the browser gets.
var webApp = push.WebConfig{
	APIKey:            "AIza-test",
	ProjectID:         "infra-lens-test",
	MessagingSenderID: "1234",
	AppID:             "1:1234:web:abcd",
	VAPIDKey:          "BPublicVapidKeyForTests",
}

const hookBody = `{"name":"Ops chat","url":"https://chat.example.com/hook","enabled":true,"secret":"s3cret-of-the-webhook",
	"headers":[{"name":"Authorization","value":"Bearer abc"}],"timeout_seconds":5,"max_attempts":3}`

func TestWebhooks_OnlyAdministratorsManageThem(t *testing.T) {
	r := notificationRouter(t)
	for _, session := range []string{viewerSession, operatorSession} {
		for _, p := range []struct{ method, path, body string }{
			{"POST", "/api/v1/webhooks/search", `{}`}, {"GET", "/api/v1/webhooks/policy", ""},
			{"POST", "/api/v1/webhooks", hookBody}, {"GET", "/api/v1/webhooks/1", ""},
			{"PATCH", "/api/v1/webhooks/1", hookBody}, {"DELETE", "/api/v1/webhooks/1", ""},
			{"POST", "/api/v1/webhooks/1/test", ""},
		} {
			if w, env := doAs(t, r, session, p.method, p.path, p.body, true); w.Code != http.StatusForbidden ||
				env.Errors[0].Code != "ERR_PERMISSION_DENIED" {
				t.Errorf("%s %s %s: %d %s", session, p.method, p.path, w.Code, w.Body)
			}
		}
	}
	if w, _ := do(t, r, "POST", "/api/v1/webhooks", hookBody, false); w.Code != http.StatusForbidden {
		t.Fatalf("create without CSRF token: %d", w.Code)
	}

	w, _ := do(t, r, "POST", "/api/v1/webhooks", hookBody, true)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "s3cret") || strings.Contains(w.Body.String(), "Bearer") ||
		!strings.Contains(w.Body.String(), `"header_names":["Authorization"]`) {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if w, env := do(t, r, "POST", "/api/v1/webhooks", hookBody, true); w.Code != http.StatusConflict || env.Errors[0].Code != "ERR_CONFLICT" {
		t.Fatalf("duplicate name: %d %s", w.Code, w.Body)
	}
	if w, _ := do(t, r, "GET", "/api/v1/webhooks/1", "", false); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "s3cret") {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	w, env := do(t, r, "POST", "/api/v1/webhooks/1/test", "", true)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"outcome":"accepted"`) || !strings.Contains(string(env.Data), `"delivery_id"`) {
		t.Fatalf("test: %d %s", w.Code, w.Body)
	}
	if w, _ := do(t, r, "GET", "/api/v1/webhooks/policy", "", false); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"max_attempts":5`) {
		t.Fatalf("policy: %d %s", w.Code, w.Body)
	}

	bad := `{"name":"Bad","url":"http://127.0.0.1/x","secret":"short","headers":[{"name":"Host","value":"x"}],"timeout_seconds":5,"max_attempts":3}`
	w, env = do(t, r, "POST", "/api/v1/webhooks", bad, true)
	got := map[string]string{}
	for _, e := range env.Errors {
		got[e.Details["field"]] = e.Message
	}
	if w.Code != http.StatusBadRequest || got["url"] == "" || got["secret"] == "" || got["headers[0].name"] != "is controlled by the platform" {
		t.Fatalf("invalid webhook: %d %v", w.Code, got)
	}

	if w, _ := do(t, r, "DELETE", "/api/v1/webhooks/1", "", true); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", w.Code)
	}
	if w, _ := do(t, r, "GET", "/api/v1/webhooks/1", "", false); w.Code != http.StatusNotFound {
		t.Fatalf("deleted webhook: %d", w.Code)
	}
}

func TestPush_DevicesBelongToTheSignedInUser(t *testing.T) {
	r := notificationRouter(t)
	const token = "fcm-S3CR3T-token:APA91b"
	body := `{"token":"` + token + `","label":"Firefox · Linux"}`
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/account/push/subscriptions", body, false); w.Code != http.StatusForbidden {
		t.Fatalf("subscribe without CSRF token: %d", w.Code)
	}
	w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/account/push/subscriptions", body, true)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "S3CR3T") || !strings.Contains(w.Body.String(), `"token_sha256"`) {
		t.Fatalf("viewer subscribes: %d %s", w.Code, w.Body)
	}

	// The administrator neither sees nor reaches the viewer's browser, and
	// gets the public web app configuration to enable push in their own.
	w, env := doAs(t, r, adminSession, "GET", "/api/v1/account/push", "", false)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"devices":[]`) ||
		!strings.Contains(string(env.Data), `"enabled":true`) || !strings.Contains(string(env.Data), `"vapid_key":"BPublicVapidKeyForTests"`) {
		t.Fatalf("admin status: %d %s", w.Code, w.Body)
	}
	for _, p := range []struct{ method, path string }{
		{"DELETE", "/api/v1/account/push/subscriptions/1"}, {"POST", "/api/v1/account/push/subscriptions/1/test"},
	} {
		if w, _ := doAs(t, r, adminSession, p.method, p.path, "", true); w.Code != http.StatusNotFound {
			t.Errorf("admin %s %s: %d", p.method, p.path, w.Code)
		}
	}

	w, env = doAs(t, r, viewerSession, "GET", "/api/v1/account/push", "", false)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"label":"Firefox · Linux"`) || strings.Contains(w.Body.String(), "S3CR3T") {
		t.Fatalf("viewer status: %d %s", w.Code, w.Body)
	}
	if w, env := doAs(t, r, viewerSession, "POST", "/api/v1/account/push/subscriptions/1/test", "", true); w.Code != http.StatusOK ||
		!strings.Contains(string(env.Data), `"outcome":"accepted"`) {
		t.Fatalf("viewer test: %d %s", w.Code, w.Body)
	}

	// Firebase replaced the token: the browser names the old one by its
	// hash and keeps a single device.
	sum := sha256.Sum256([]byte(token))
	rotated := `{"token":"fcm-rotated","previous_token_sha256":"` + hex.EncodeToString(sum[:]) + `","label":"Firefox · Linux"}`
	if w, _ := doAs(t, r, viewerSession, "POST", "/api/v1/account/push/subscriptions", rotated, true); w.Code != http.StatusCreated {
		t.Fatalf("viewer rotates: %d %s", w.Code, w.Body)
	}
	if _, env := doAs(t, r, viewerSession, "GET", "/api/v1/account/push", "", false); strings.Count(string(env.Data), `"token_sha256"`) != 1 {
		t.Fatalf("rotation keeps one device: %s", env.Data)
	}

	for _, bad := range []struct{ body, field string }{
		{`{"token":"has space","label":"x"}`, "token"},
		{`{"token":"t","previous_token_sha256":"nothex"}`, "previous_token_sha256"},
	} {
		w, env = doAs(t, r, viewerSession, "POST", "/api/v1/account/push/subscriptions", bad.body, true)
		if w.Code != http.StatusBadRequest || len(env.Errors) == 0 || env.Errors[0].Details["field"] != bad.field {
			t.Errorf("%s: %d %s", bad.body, w.Code, w.Body)
		}
	}
	if w, _ := doAs(t, r, viewerSession, "DELETE", "/api/v1/account/push/subscriptions/2", "", true); w.Code != http.StatusNoContent {
		t.Fatalf("viewer revokes: %d", w.Code)
	}
}

func TestPush_WithoutFirebaseItIsOff(t *testing.T) {
	r, _ := newRouter(t, func(h *handler.Handlers) {
		rec := &audit.Recorder{
			Repo: auditRepo{},
			Log:  nopLogger{},
			Now:  time.Now,
		}
		h.Push = &push.Service{
			Repo:  &pushRepo{rows: map[uint]entity.PushSubscription{}},
			Enc:   enc{},
			Audit: rec,
			Now:   time.Now,
		}
	})
	w, env := doAs(t, r, viewerSession, "GET", "/api/v1/account/push", "", false)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"enabled":false`) || !strings.Contains(string(env.Data), `"firebase":null`) {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	w, env = doAs(t, r, viewerSession, "POST", "/api/v1/account/push/subscriptions", `{"token":"t"}`, true)
	if w.Code != http.StatusUnprocessableEntity || len(env.Errors) == 0 || env.Errors[0].Code != "ERR_PUSH_DISABLED" {
		t.Fatalf("subscribe: %d %s", w.Code, w.Body)
	}
}
