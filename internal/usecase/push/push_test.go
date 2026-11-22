package push

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/infra/crypto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

type memRepo struct {
	mu   sync.Mutex
	rows map[uint]entity.PushSubscription
	next uint
}

var _ port.PushRepository = (*memRepo)(nil)

func (r *memRepo) Save(_ context.Context, s *entity.PushSubscription) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, x := range r.rows {
		if bytes.Equal(x.TokenHash, s.TokenHash) { // a known token moves to the new user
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

func (r *memRepo) ListByUser(_ context.Context, userID uint) ([]entity.PushSubscription, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []entity.PushSubscription
	for id := uint(1); id <= r.next; id++ {
		if s, ok := r.rows[id]; ok && s.UserID == userID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (r *memRepo) GetByID(_ context.Context, id uint) (*entity.PushSubscription, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.rows[id]
	if !ok {
		return nil, errs.ErrNotFound
	}
	return &s, nil
}

func (r *memRepo) Delete(_ context.Context, id uint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[id]; !ok {
		return errs.ErrNotFound
	}
	delete(r.rows, id)
	return nil
}

func (r *memRepo) DeleteOwnedByHash(_ context.Context, userID uint, hash []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, s := range r.rows {
		if s.UserID == userID && bytes.Equal(s.TokenHash, hash) {
			delete(r.rows, id)
		}
	}
	return nil
}

func (r *memRepo) RecordResult(_ context.Context, id uint, at time.Time, errMsg string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.rows[id]
	if errMsg == "" {
		s.LastSuccessAt = &at
	} else {
		s.LastFailureAt, s.LastError = &at, errMsg
	}
	r.rows[id] = s
	return nil
}

type sent struct {
	token string
	msg   port.PushMessage
}

type fakeSender struct {
	mu     sync.Mutex
	result port.SendResult
	sent   []sent
}

func (f *fakeSender) Send(_ context.Context, token string, msg port.PushMessage) port.SendResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sent{token, msg})
	return f.result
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

type env struct {
	svc    *Service
	repo   *memRepo
	sender *fakeSender
	audit  *auditRepo
}

var web = &WebConfig{
	APIKey:            "AIza-public",
	ProjectID:         "infra-push",
	MessagingSenderID: "123",
	AppID:             "1:123:web:abc",
	VAPIDKey:          strings.Repeat("B", 87),
}

func newEnv(t *testing.T) *env {
	t.Helper()
	enc, err := crypto.NewEncryptor(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		repo:  &memRepo{rows: map[uint]entity.PushSubscription{}},
		audit: &auditRepo{},
		sender: &fakeSender{result: port.SendResult{
			Outcome: port.SendAccepted,
			Status:  200,
		}},
	}
	now := func() time.Time { return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC) }
	e.svc = &Service{
		Repo:   e.repo,
		Enc:    enc,
		Sender: e.sender,
		Web:    web,
		Audit: &audit.Recorder{
			Repo: e.audit,
			Now:  now,
		},
		Now: now,
	}
	return e
}

func hashHex(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func TestSubscribe_StoresTheTokenEncryptedAndAuditsWithoutIt(t *testing.T) {
	e := newEnv(t)
	sub, err := e.svc.Subscribe(context.Background(), 1, SubscribeInput{
		Token: "fcm:S3CR3T-token",
		Label: " Chrome · Linux ",
	})
	if err != nil {
		t.Fatal(err)
	}
	row := e.repo.rows[sub.ID]
	if bytes.Contains(row.Token, []byte("S3CR3T")) || hex.EncodeToString(row.TokenHash) != hashHex("fcm:S3CR3T-token") ||
		row.Label != "Chrome · Linux" {
		t.Fatalf("stored %+v", row)
	}
	ev := e.audit.events[0]
	if ev.Operation != "push.subscribe" || strings.Contains(ev.Detail+ev.TargetLabel, "S3CR3T") {
		t.Fatalf("audit %+v", ev)
	}
	for name, in := range map[string]SubscribeInput{
		"no token": {},
		"spaces":   {Token: "a b"},
		"bad previous": {
			Token:               "fcm:ok",
			PreviousTokenSHA256: "nothex",
		},
		"long label": {
			Token: "fcm:ok",
			Label: strings.Repeat("x", notification.MaxLabelLength+1),
		},
	} {
		var v *errs.ValidationError
		if _, err := e.svc.Subscribe(context.Background(), 1, in); !errors.As(err, &v) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSubscribe_ARotatedTokenReplacesTheOldDevice(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	old, err := e.svc.Subscribe(ctx, 1, SubscribeInput{
		Token: "fcm:old",
		Label: "Chrome",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Subscribe(ctx, 1, SubscribeInput{
		Token:               "fcm:new",
		PreviousTokenSHA256: hashHex("fcm:old"),
		Label:               "Chrome",
	}); err != nil {
		t.Fatal(err)
	}
	devices, _ := e.repo.ListByUser(ctx, 1)
	if len(devices) != 1 || devices[0].ID == old.ID || hex.EncodeToString(devices[0].TokenHash) != hashHex("fcm:new") {
		t.Fatalf("devices after rotation %+v", devices)
	}
	// Another user's device can't be removed by naming its hash.
	if _, err := e.svc.Subscribe(ctx, 2, SubscribeInput{
		Token:               "fcm:other",
		PreviousTokenSHA256: hashHex("fcm:new"),
	}); err != nil {
		t.Fatal(err)
	}
	if devices, _ := e.repo.ListByUser(ctx, 1); len(devices) != 1 {
		t.Fatalf("user 1 lost a device to user 2: %+v", devices)
	}
}

func TestSubscribe_LimitsDevicesPerUserButAllowsARotation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range notification.MaxDevices {
		if _, err := e.svc.Subscribe(ctx, 1, SubscribeInput{Token: fmt.Sprintf("fcm:%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Subscribe(ctx, 1, SubscribeInput{Token: "fcm:one-more"}); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := e.svc.Subscribe(ctx, 1, SubscribeInput{
		Token:               "fcm:rotated",
		PreviousTokenSHA256: hashHex("fcm:0"),
	}); err != nil {
		t.Fatalf("a rotation at the limit: %v", err)
	}
}

func TestDisabled_WithoutFirebaseNothingIsEnabledOrSent(t *testing.T) {
	e := newEnv(t)
	e.svc.Sender, e.svc.Web = nil, nil
	ctx := context.Background()
	if _, err := e.svc.Subscribe(ctx, 1, SubscribeInput{Token: "fcm:x"}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("subscribe: %v", err)
	}
	if st, err := e.svc.Status(ctx, 1); err != nil || st.Web != nil {
		t.Fatalf("status %+v %v", st, err)
	}
	id := uint(1)
	if r := e.svc.Deliver(ctx, &entity.NotificationDelivery{SubscriptionID: &id}); r.Outcome != port.SendRejected {
		t.Fatalf("deliver %+v", r)
	}
}

func TestDevices_BelongOnlyToTheirUser(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sub, err := e.svc.Subscribe(ctx, 1, SubscribeInput{Token: "fcm:ana"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Unsubscribe(ctx, 2, sub.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("someone else's device: %v", err)
	}
	if _, err := e.svc.Test(ctx, 2, sub.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("someone else's test: %v", err)
	}
	if err := e.svc.Unsubscribe(ctx, 1, sub.ID); err != nil {
		t.Fatal(err)
	}
}

func TestDeliver_SendsDataWithTheAlertAndServerActions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sub, err := e.svc.Subscribe(ctx, 1, SubscribeInput{Token: "fcm:ana"})
	if err != nil {
		t.Fatal(err)
	}
	alert, server := uint(12), uint(7)
	payload, _ := json.Marshal(notification.AlertNotice(notification.EventAlertOpened, vo.SeverityCritical, alert))
	d := &entity.NotificationDelivery{
		SubscriptionID: &sub.ID,
		AlertID:        &alert,
		ServerID:       &server,
		Severity:       vo.SeverityCritical,
		EventType:      notification.EventAlertOpened,
		PublicID:       "dlv-1",
		Payload:        payload,
	}
	if r := e.svc.Deliver(ctx, d); r.Outcome != port.SendAccepted {
		t.Fatalf("deliver %+v", r)
	}
	got := e.sender.sent[0]
	if got.token != "fcm:ana" || got.msg.Urgency != "high" || got.msg.Topic != "alert-12" || got.msg.TTL != time.Hour {
		t.Fatalf("message %+v", got)
	}
	data := got.msg.Data
	if data["url"] != "/alerts?alerta=12" || data["alert_id"] != "12" || data["server_id"] != "7" ||
		data["severity"] != "critical" || data["delivery_id"] != "dlv-1" || !strings.HasPrefix(data["title"], "infra-lens") {
		t.Fatalf("data %v", data)
	}
	var actions []notification.PushAction
	if err := json.Unmarshal([]byte(data["actions"]), &actions); err != nil || len(actions) != 2 || actions[1].URL != "/servers/7" {
		t.Fatalf("actions %q %v", data["actions"], err)
	}
}

func TestDeliverAndTest_RemoveADeviceFirebaseNoLongerKnows(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sub, err := e.svc.Subscribe(ctx, 1, SubscribeInput{Token: "fcm:gone"})
	if err != nil {
		t.Fatal(err)
	}
	e.sender.result = port.SendResult{
		Outcome: port.SendRejected,
		Status:  404,
		Error:   "FCM UNREGISTERED",
		Gone:    true,
	}
	r, err := e.svc.Test(ctx, 1, sub.ID)
	if err != nil || !r.Removed {
		t.Fatalf("test %+v %v", r, err)
	}
	if _, err := e.repo.GetByID(ctx, sub.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("unregistered device kept: %v", err)
	}
	if e.sender.sent[0].msg.Data["test"] != "true" {
		t.Fatalf("test data %v", e.sender.sent[0].msg.Data)
	}
	if d := e.svc.Deliver(ctx, &entity.NotificationDelivery{SubscriptionID: &sub.ID}); d.Outcome != port.SendRejected {
		t.Fatalf("a removed device: %+v", d)
	}
}
