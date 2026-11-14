package http_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/adapter/inbound/http/handler"
	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/delivery"
	"github.com/raykavin/infra-lens/internal/usecase/rule"
)

type ruleRepo struct {
	mu   sync.Mutex
	rows map[uint]entity.NotificationRule
	next uint
}

func (r *ruleRepo) taken(name string, id uint) bool {
	for _, x := range r.rows {
		if x.ID != id && strings.EqualFold(x.Name, name) {
			return true
		}
	}
	return false
}

func (r *ruleRepo) Create(_ context.Context, x *entity.NotificationRule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.taken(x.Name, 0) {
		return errs.ErrConflict
	}
	r.next++
	x.ID = r.next
	r.rows[x.ID] = *x
	return nil
}

func (r *ruleRepo) Update(_ context.Context, x *entity.NotificationRule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.taken(x.Name, x.ID) {
		return errs.ErrConflict
	}
	r.rows[x.ID] = *x
	return nil
}

func (r *ruleRepo) GetByID(_ context.Context, id uint) (*entity.NotificationRule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	x, ok := r.rows[id]
	if !ok {
		return nil, errs.ErrNotFound
	}
	return &x, nil
}

func (r *ruleRepo) Search(context.Context, string, pagination.Page) (pagination.Result[entity.NotificationRule], error) {
	list, _ := r.ListEnabled(context.Background()) // the fake never fails
	return pagination.Result[entity.NotificationRule]{
		Data:       list,
		Total:      len(list),
		Page:       1,
		PerPage:    20,
		TotalPages: 1,
	}, nil
}

func (r *ruleRepo) Delete(_ context.Context, id uint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[id]; !ok {
		return errs.ErrNotFound
	}
	delete(r.rows, id)
	return nil
}

// ListEnabled returns every rule here: the HTTP tests only list them.
func (r *ruleRepo) ListEnabled(context.Context) ([]entity.NotificationRule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var list []entity.NotificationRule
	for _, x := range r.rows {
		list = append(list, x)
	}
	slices.SortFunc(list, func(a, b entity.NotificationRule) int { return int(a.ID) - int(b.ID) })
	return list, nil
}

// knownUsers are the users who signed in: Ana as an operator, Bruno with
// a role the platform does not recognize.
type knownUsers struct{ port.UserRepository }

var recipients = []entity.User{
	{
		ID:      1,
		Issuer:  "https://sso.test",
		Subject: "ana",
		Name:    "Ana",
		Email:   "ana@example.com",
		Roles:   entity.Roles{"il-operator"},
	},
	{
		ID:      2,
		Issuer:  "https://sso.test",
		Subject: "bruno",
		Name:    "Bruno",
		Roles:   entity.Roles{"guest"},
	},
}

func (knownUsers) Get(_ context.Context, id uint) (*entity.User, error) {
	for _, u := range recipients {
		if u.ID == id {
			return &u, nil
		}
	}
	return nil, errs.ErrNotFound
}

func (knownUsers) List(context.Context) ([]entity.User, error) { return recipients, nil }

type deliveryRepo struct{ port.DeliveryRepository }

var history = entity.NotificationDelivery{
	ID:        1,
	PublicID:  "dlv-1",
	EventType: "alert.opened",
	Kind:      vo.AlertCPU,
	Rules: entity.JSONList[entity.RuleRef]{{
		ID:   1,
		Name: "Production",
	}},
	Channel:     entity.ChannelWebhook,
	Target:      "webhook:1",
	Destination: "Ops chat",
	Payload:     []byte(`{"type":"alert.opened"}`),
	Status:      entity.DeliveryFailed,
	Attempts:    1,
	MaxAttempts: 3,
	LastStatus:  400,
	LastError:   "HTTP 400",
}

func (deliveryRepo) Search(_ context.Context, f port.DeliveryFilter, _ pagination.Page) (pagination.Result[entity.NotificationDelivery], error) {
	var list []entity.NotificationDelivery
	if f.Status == "" || f.Status == history.Status {
		d := history
		d.Payload = nil // the repository leaves payloads out of searches
		list = append(list, d)
	}
	return pagination.Result[entity.NotificationDelivery]{
		Data:       list,
		Total:      len(list),
		Page:       1,
		PerPage:    20,
		TotalPages: 1,
	}, nil
}

func (deliveryRepo) GetByID(_ context.Context, id uint64) (*entity.NotificationDelivery, error) {
	if id != history.ID {
		return nil, errs.ErrNotFound
	}
	d := history
	return &d, nil
}

func (deliveryRepo) Attempts(context.Context, uint64) ([]entity.NotificationAttempt, error) {
	return []entity.NotificationAttempt{{
		DeliveryID: 1,
		Number:     1,
		Outcome:    string(port.SendRejected),
		Status:     400,
		Error:      "HTTP 400",
		Response:   "bad payload",
	}}, nil
}

func ruleRouter(t *testing.T) *gin.Engine {
	t.Helper()
	r, _ := newRouter(t, func(h *handler.Handlers) {
		rec := &audit.Recorder{
			Repo: auditRepo{},
			Log:  nopLogger{},
			Now:  time.Now,
		}
		hooks := &hookRepo{
			rows: map[uint]entity.Webhook{1: {
				ID:      1,
				Name:    "Ops chat",
				Enabled: true,
			},
				2: {
					ID:      2,
					Name:    "Pager",
					Enabled: true,
				}},
			next: 2,
		}
		devices := &pushRepo{
			rows: map[uint]entity.PushSubscription{1: {
				ID:     1,
				UserID: 1,
				Label:  "Firefox",
			},
				2: {
					ID:     2,
					UserID: 1,
					Label:  "Chrome",
				}},
			next: 2,
		}
		h.Rules = &rule.Service{
			Repo:     &ruleRepo{rows: map[uint]entity.NotificationRule{}},
			Servers:  knownServer{},
			Webhooks: hooks,
			Users:    knownUsers{},
			Push:     devices,
			Audit:    rec,
			Now:      time.Now,
			Mapping:  access.Mapping{access.Viewer: {"il-viewer"}, access.Operator: {"il-operator"}, access.Admin: {"il-admin"}},
		}
		h.Deliveries = &delivery.Service{Repo: deliveryRepo{}}
	})
	return r
}

const ruleBody = `{"name":"Production","description":"on call","enabled":true,"kinds":["cpu","disk","cpu"],
	"min_severity":"warning","on_open":true,"on_recovery":true,"server_ids":[7],"tags":["prod"],"cooldown_seconds":600,
	"webhook_ids":[1,2,1],"user_ids":[1,2]}`

func TestRules_OnlyAdministratorsManageRulesAndReadDeliveries(t *testing.T) {
	r := ruleRouter(t)
	for _, session := range []string{viewerSession, operatorSession} {
		for _, p := range []struct{ method, path, body string }{
			{"POST", "/api/v1/notification-rules/search", `{}`}, {"GET", "/api/v1/notification-rules/recipients", ""},
			{"POST", "/api/v1/notification-rules", ruleBody}, {"GET", "/api/v1/notification-rules/1", ""},
			{"PATCH", "/api/v1/notification-rules/1", ruleBody}, {"DELETE", "/api/v1/notification-rules/1", ""},
			{"POST", "/api/v1/notification-deliveries/search", `{}`}, {"GET", "/api/v1/notification-deliveries/1", ""},
		} {
			if w, env := doAs(t, r, session, p.method, p.path, p.body, true); w.Code != http.StatusForbidden ||
				env.Errors[0].Code != "ERR_PERMISSION_DENIED" {
				t.Errorf("%s %s %s: %d %s", session, p.method, p.path, w.Code, w.Body)
			}
		}
	}
	for _, p := range []struct{ method, path, body string }{
		{"POST", "/api/v1/notification-rules", ruleBody}, {"PATCH", "/api/v1/notification-rules/1", ruleBody},
		{"DELETE", "/api/v1/notification-rules/1", ""},
	} {
		if w, _ := do(t, r, p.method, p.path, p.body, false); w.Code != http.StatusForbidden {
			t.Errorf("%s %s without CSRF token: %d", p.method, p.path, w.Code)
		}
	}
}

func TestRules_KeepManyRecipientsWithoutDuplicates(t *testing.T) {
	r := ruleRouter(t)
	w, env := do(t, r, "POST", "/api/v1/notification-rules", ruleBody, true)
	got := decode[struct {
		ID         uint     `json:"id"`
		Kinds      []string `json:"kinds"`
		WebhookIDs []uint   `json:"webhook_ids"`
		UserIDs    []uint   `json:"user_ids"`
		UpdatedBy  string   `json:"updated_by"`
	}](t, env)
	if w.Code != http.StatusCreated || !slices.Equal(got.WebhookIDs, []uint{1, 2}) || !slices.Equal(got.UserIDs, []uint{1, 2}) ||
		!slices.Equal(got.Kinds, []string{"cpu", "disk"}) || got.UpdatedBy != "il-admin" {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if w, env := do(t, r, "POST", "/api/v1/notification-rules", strings.Replace(ruleBody, "Production", "PRODUCTION", 1), true); w.Code != http.StatusConflict ||
		env.Errors[0].Code != "ERR_CONFLICT" {
		t.Fatalf("duplicate name: %d %s", w.Code, w.Body)
	}

	patch := `{"name":"Production","enabled":true,"min_severity":"critical","on_open":true,"webhook_ids":[],"user_ids":[1]}`
	w, env = do(t, r, "PATCH", "/api/v1/notification-rules/1", patch, true)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"webhook_ids":[]`) || !strings.Contains(string(env.Data), `"user_ids":[1]`) ||
		!strings.Contains(string(env.Data), `"min_severity":"critical"`) {
		t.Fatalf("update: %d %s", w.Code, w.Body)
	}
	if w, _ := do(t, r, "GET", "/api/v1/notification-rules/1", "", false); w.Code != http.StatusOK {
		t.Fatalf("get: %d", w.Code)
	}
	if w, env := do(t, r, "POST", "/api/v1/notification-rules/search", `{"query":"prod"}`, true); w.Code != http.StatusOK ||
		!strings.Contains(string(env.Data), `"total":1`) {
		t.Fatalf("search: %d %s", w.Code, w.Body)
	}
	for _, p := range []struct{ method, path, body string }{
		{"GET", "/api/v1/notification-rules/9", ""}, {"PATCH", "/api/v1/notification-rules/9", patch},
		{"DELETE", "/api/v1/notification-rules/9", ""}, {"GET", "/api/v1/notification-rules/x", ""},
	} {
		if w, _ := do(t, r, p.method, p.path, p.body, true); w.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d", p.method, p.path, w.Code)
		}
	}
	if w, _ := do(t, r, "DELETE", "/api/v1/notification-rules/1", "", true); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", w.Code)
	}
}

func TestRules_RejectInvalidRulesFieldByField(t *testing.T) {
	r := ruleRouter(t)
	errors := func(body string) map[string]string {
		t.Helper()
		w, env := do(t, r, "POST", "/api/v1/notification-rules", body, true)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		got := map[string]string{}
		for _, e := range env.Errors {
			got[e.Details["field"]] = e.Message
		}
		return got
	}
	if got := errors(`{"name":"x","min_severity":"info","on_open":true}`); got["min_severity"] == "" {
		t.Fatalf("binding: %v", got)
	}
	got := errors(`{"name":" ","enabled":true,"kinds":["load"],"min_severity":"warning","server_ids":[8],
		"cooldown_seconds":-1,"repeat_seconds":60,"webhook_ids":[99],"user_ids":[42]}`)
	for _, field := range []string{"name", "kinds", "on_open", "server_ids", "cooldown_seconds", "repeat_seconds", "webhook_ids", "user_ids"} {
		if got[field] == "" {
			t.Errorf("no error for %s: %v", field, got)
		}
	}
}

func TestRules_RecipientsShowWhoCanReceive(t *testing.T) {
	r := ruleRouter(t)
	w, env := do(t, r, "GET", "/api/v1/notification-rules/recipients", "", false)
	got := decode[[]struct {
		ID         uint `json:"id"`
		Alerts     bool `json:"alerts"`
		Containers bool `json:"containers"`
		Devices    int  `json:"devices"`
	}](t, env)
	// Ana may see alerts and containers and has two browsers; Bruno has no
	// recognized role, so rules never notify him.
	if w.Code != http.StatusOK || len(got) != 2 || !got[0].Alerts || !got[0].Containers || got[0].Devices != 2 ||
		got[1].Alerts || got[1].Devices != 0 {
		t.Fatalf("recipients: %d %s", w.Code, w.Body)
	}
}

func TestDeliveries_HistoryShowsAttemptsAndPayloadOnlyInDetail(t *testing.T) {
	r := ruleRouter(t)
	w, env := do(t, r, "POST", "/api/v1/notification-deliveries/search", `{"status":"failed"}`, true)
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"public_id":"dlv-1"`) || strings.Contains(string(env.Data), `"payload"`) {
		t.Fatalf("search: %d %s", w.Code, w.Body)
	}
	if w, env := do(t, r, "POST", "/api/v1/notification-deliveries/search", `{"status":"lost"}`, true); w.Code != http.StatusBadRequest ||
		env.Errors[0].Details["field"] != "status" {
		t.Fatalf("invalid status: %d %s", w.Code, w.Body)
	}
	w, env = do(t, r, "GET", "/api/v1/notification-deliveries/1", "", false)
	detail := decode[struct {
		Attempts   int               `json:"attempts"`
		AttemptLog []json.RawMessage `json:"attempt_log"`
	}](t, env)
	// The attempt list must not hide the attempts count of the delivery.
	if w.Code != http.StatusOK || !strings.Contains(string(env.Data), `"payload":{"type":"alert.opened"}`) || detail.Attempts != 1 ||
		len(detail.AttemptLog) != 1 || !strings.Contains(string(env.Data), `"response":"bad payload"`) ||
		!strings.Contains(string(env.Data), `"next_attempt_at":null`) {
		t.Fatalf("detail: %d %s", w.Code, w.Body)
	}
	for _, id := range []string{"9", "x", "-1"} {
		if w, _ := do(t, r, "GET", "/api/v1/notification-deliveries/"+id, "", false); w.Code != http.StatusNotFound {
			t.Errorf("delivery %s: %d", id, w.Code)
		}
	}
}
