package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/egress"
	sender "github.com/raykavin/infra-lens/internal/adapter/outbound/webhook"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/infra/crypto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// In-memory doubles; embedded interfaces panic on unexpected calls.

type memRepo struct {
	port.WebhookRepository
	mu   sync.Mutex
	rows map[uint]entity.Webhook
	next uint
}

func (r *memRepo) Create(_ context.Context, w *entity.Webhook) error {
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

func (r *memRepo) Update(_ context.Context, w *entity.Webhook) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[w.ID] = *w
	return nil
}

func (r *memRepo) GetByID(_ context.Context, id uint) (*entity.Webhook, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.rows[id]
	if !ok {
		return nil, errs.ErrNotFound
	}
	return &w, nil
}

func (r *memRepo) Search(context.Context, string, pagination.Page) (pagination.Result[entity.Webhook], error) {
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

type auditRepo struct {
	port.AuditRepository
	mu     sync.Mutex
	events []entity.AuditEvent
}

func (a *auditRepo) Insert(_ context.Context, e *entity.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, *e)
	return nil
}

func (a *auditRepo) last() entity.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.events[len(a.events)-1]
}

type limits struct{ v settings.Values }

func (l limits) Current() settings.Snapshot { return settings.NewSnapshot(l.v, nil) }

type env struct {
	svc   *Service
	repo  *memRepo
	audit *auditRepo
	enc   port.Encryptor
	ctx   context.Context
}

var at = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func newEnv(t *testing.T) *env {
	t.Helper()
	enc, err := crypto.NewEncryptor(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	// Test receivers listen on the loopback, so the policy allows it explicitly.
	policy := notification.Policy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	e := &env{
		repo:  &memRepo{rows: map[uint]entity.Webhook{}},
		audit: &auditRepo{},
		enc:   enc,
		ctx: userctx.WithActor(context.Background(), userctx.Actor{
			UserID: 1,
			Name:   "Ana",
		}),
	}
	now := func() time.Time { return at }
	e.svc = &Service{
		Repo: e.repo,
		Enc:  enc,
		Sender: sender.Sender{
			Client: egress.Client(policy),
			Now:    now,
		},
		Settings: limits{settings.Values{Notifications: settings.Notifications{
			WebhookMaxTimeout: 10 * time.Second,
			MaxAttempts:       5,
		}}},
		Policy: policy,
		Audit: &audit.Recorder{
			Repo: e.audit,
			Log:  nil,
			Now:  now,
		},
		Now: now,
	}
	return e
}

func ptr(s string) *string { return &s }

func valid(url string) Input {
	return Input{
		Name:           "Ops chat",
		URL:            url,
		Enabled:        true,
		Secret:         ptr("s3cret-of-the-webhook"),
		TimeoutSeconds: 5,
		MaxAttempts:    3,
		Headers: []Header{{
			Name:  "authorization",
			Value: ptr("Bearer abc"),
		}, {
			Name:  "X-Team",
			Value: ptr("ops"),
		}},
	}
}

func fields(err error) map[string]string {
	out := map[string]string{}
	var v *errs.ValidationError
	if errors.As(err, &v) {
		for _, f := range v.Fields {
			out[f.Field] = f.Message
		}
	}
	return out
}

func (e *env) stored(t *testing.T, id uint) (secret string, headers map[string]string) {
	t.Helper()
	w := e.repo.rows[id]
	plain, err := e.enc.Decrypt(w.Secret)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.svc.headers(&w)
	if err != nil {
		t.Fatal(err)
	}
	return string(plain), h
}

func TestCreate_StoresSecretsEncryptedAndShowsOnlyHeaderNames(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Create(e.ctx, valid("https://chat.example.com/hooks/T0K3N"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.HeaderNames, []string{"Authorization", "X-Team"}) {
		t.Fatalf("header names %v", v.HeaderNames)
	}
	row := e.repo.rows[v.Webhook.ID]
	if bytes.Contains(row.Secret, []byte("s3cret")) || bytes.Contains(row.Headers, []byte("Bearer")) {
		t.Fatal("secret or header value stored in clear")
	}
	if secret, h := e.stored(t, v.Webhook.ID); secret != "s3cret-of-the-webhook" || h["Authorization"] != "Bearer abc" {
		t.Fatalf("stored %q %v", secret, h)
	}
	ev := e.audit.last()
	if ev.Operation != "webhook.create" || ev.Actor != "Ana" || ev.Detail != "chat.example.com" || row.UpdatedBy != "Ana" {
		t.Fatalf("audit %+v, updated by %q", ev, row.UpdatedBy)
	}
}

func TestCreate_RefusesWhatBreaksTheRules(t *testing.T) {
	e := newEnv(t)
	in := valid("http://10.1.2.3/hook")
	in.Secret = nil
	in.TimeoutSeconds, in.MaxAttempts = 30, 9
	in.Headers = []Header{{
		Name:  "X-Team",
		Value: ptr("a"),
	}, {
		Name:  "x-team",
		Value: ptr("b"),
	},
		{
			Name:  "X-InfraLens-Signature",
			Value: ptr("forged"),
		}, {Name: "X-Empty"}}
	got := fields(func() error { _, err := e.svc.Create(e.ctx, in); return err }())
	want := map[string]string{
		"url":              "points to a private address outside the allowed networks",
		"secret":           "is required",
		"timeout_seconds":  "must be between 1 and 10",
		"max_attempts":     "must be between 1 and 5",
		"headers[1].name":  "is repeated",
		"headers[2].name":  "is controlled by the platform",
		"headers[3].value": "is required",
	}
	for k, msg := range want {
		if got[k] != msg {
			t.Errorf("%s: got %q, want %q", k, got[k], msg)
		}
	}
	if len(e.repo.rows) != 0 {
		t.Fatal("invalid webhook stored")
	}
}

func TestUpdate_KeepsTheSecretAndHeaderValuesLeftOut(t *testing.T) {
	e := newEnv(t)
	v, err := e.svc.Create(e.ctx, valid("https://chat.example.com/hook"))
	if err != nil {
		t.Fatal(err)
	}
	in := valid("https://chat.example.com/v2")
	in.Secret = nil
	in.Enabled = false
	in.Headers = []Header{{Name: "Authorization"}, {
		Name:  "X-New",
		Value: ptr("1"),
	}}
	up, err := e.svc.Update(e.ctx, v.Webhook.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	secret, h := e.stored(t, v.Webhook.ID)
	if secret != "s3cret-of-the-webhook" || len(h) != 2 || h["Authorization"] != "Bearer abc" || h["X-New"] != "1" {
		t.Fatalf("after update: secret %q, headers %v", secret, h)
	}
	if up.Webhook.Enabled || up.Webhook.URL != "https://chat.example.com/v2" || e.audit.last().Detail != "chat.example.com" {
		t.Fatalf("update %+v, audit %+v", up.Webhook, e.audit.last())
	}

	// Leaving headers out keeps them all; a new secret replaces the old one.
	in.Headers, in.Secret = nil, ptr("another-long-secret!")
	if _, err := e.svc.Update(e.ctx, v.Webhook.ID, in); err != nil {
		t.Fatal(err)
	}
	if secret, h := e.stored(t, v.Webhook.ID); secret != "another-long-secret!" || len(h) != 2 {
		t.Fatalf("after second update: %q %v", secret, h)
	}
	if e.audit.last().Detail != "chat.example.com; secret replaced" {
		t.Fatalf("audit detail %q", e.audit.last().Detail)
	}

	// A header the webhook doesn't have needs a value.
	in.Headers = []Header{{Name: "X-Unknown"}}
	if got := fields(func() error { _, err := e.svc.Update(e.ctx, v.Webhook.ID, in); return err }()); got["headers[0].value"] != "is required" {
		t.Fatalf("unknown header without value: %v", got)
	}
}

func TestTest_SignsWithTheStoredSecretMarksItAsATestAndAudits(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var got *http.Request
	var body []byte
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got = r
		body, _ = io.ReadAll(r.Body) // checked below
		w.WriteHeader(status)
		_, _ = w.Write([]byte("try later")) // the excerpt is checked below
	}))
	defer srv.Close()

	v, err := e.svc.Create(e.ctx, valid(srv.URL+"/hook"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Test(e.ctx, v.Webhook.ID)
	if err != nil || res.Outcome != port.SendAccepted || res.Status != http.StatusNoContent {
		t.Fatalf("test send: %+v %v", res, err)
	}
	var env notification.Envelope
	if err := json.Unmarshal(body, &env); err != nil || !env.Test || env.Type != "test" || env.Version != 1 || env.ID == "" {
		t.Fatalf("payload %s: %v", body, err)
	}
	mac := hmac.New(sha256.New, []byte("s3cret-of-the-webhook"))
	mac.Write([]byte(got.Header.Get(sender.HeaderTimestamp) + "." + res.DeliveryID + "."))
	mac.Write(body)
	if got.Header.Get(sender.HeaderSignature) != "v1="+hex.EncodeToString(mac.Sum(nil)) || got.Header.Get("Authorization") != "Bearer abc" {
		t.Fatalf("signature or custom header wrong: %v", got.Header)
	}
	if ev := e.audit.last(); ev.Operation != "webhook.test" || ev.Result != entity.AuditSuccess || ev.Detail != "accepted (HTTP 204)" {
		t.Fatalf("audit %+v", ev)
	}

	mu.Lock()
	status = http.StatusServiceUnavailable
	mu.Unlock()
	res, err = e.svc.Test(e.ctx, v.Webhook.ID)
	if err != nil || res.Outcome != port.SendFailed || res.Response != "try later" {
		t.Fatalf("failed test send: %+v %v", res, err)
	}
	if ev := e.audit.last(); ev.Result != entity.AuditFailure || ev.Detail != "failed (HTTP 503): HTTP 503" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestSearch_ListsWithoutSecrets(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Create(e.ctx, valid("https://chat.example.com/hook")); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Search(e.ctx, "", pagination.Page{
		Number:  1,
		PerPage: 20,
	})
	if err != nil || res.Total != 1 || len(res.Data[0].HeaderNames) != 2 {
		t.Fatalf("search %+v %v", res, err)
	}
	if _, err := e.svc.GetByID(e.ctx, 99); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("missing webhook: %v", err)
	}
}
