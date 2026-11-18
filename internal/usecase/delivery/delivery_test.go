package delivery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/gobox/database/migrate"
	"github.com/raykavin/gobox/pagination"
	"gorm.io/gorm"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	"github.com/raykavin/infra-lens/internal/domain/access"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/infra/database"
	"github.com/raykavin/infra-lens/internal/port"
)

var t0 = time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)

// channel stands in for a webhook or push service: no network, scripted
// outcomes (the last one repeats).
type channel struct {
	mu       sync.Mutex
	outcomes []port.SendResult
	sent     []entity.NotificationDelivery
	during   func() // runs inside each send (e.g. the process stopping)
}

func (c *channel) Deliver(_ context.Context, d *entity.NotificationDelivery) port.SendResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.during != nil {
		c.during()
	}
	c.sent = append(c.sent, *d)
	res := port.SendResult{
		Outcome: port.SendAccepted,
		Status:  204,
	}
	if len(c.outcomes) > 0 {
		res = c.outcomes[0]
		if len(c.outcomes) > 1 {
			c.outcomes = c.outcomes[1:]
		}
	}
	return res
}

func (c *channel) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sent)
}

type settings struct{}

func (settings) Current() ds.Snapshot {
	return ds.NewSnapshot(ds.Values{Notifications: ds.Notifications{
		WebhookMaxTimeout: 10 * time.Second,
		MaxAttempts:       3,
	}}, nil)
}

type nopEvents struct{}

func (nopEvents) Publish(port.Event) {}

type nopLogger struct{}

func (l nopLogger) WithField(string, any) port.Logger     { return l }
func (l nopLogger) WithFields(map[string]any) port.Logger { return l }
func (l nopLogger) WithError(error) port.Logger           { return l }
func (nopLogger) Print(...any)                            {}
func (nopLogger) Debug(...any)                            {}
func (nopLogger) Info(...any)                             {}
func (nopLogger) Warn(...any)                             {}
func (nopLogger) Error(...any)                            {}
func (nopLogger) Fatal(...any)                            {}
func (nopLogger) Panic(...any)                            {}
func (nopLogger) Printf(string, ...any)                   {}
func (nopLogger) Debugf(string, ...any)                   {}
func (nopLogger) Infof(string, ...any)                    {}
func (nopLogger) Warnf(string, ...any)                    {}
func (nopLogger) Errorf(string, ...any)                   {}
func (nopLogger) Fatalf(string, ...any)                   {}
func (nopLogger) Panicf(string, ...any)                   {}

type env struct {
	t       *testing.T
	gdb     *gorm.DB
	db      *postgres.DB
	svc     *Service
	now     time.Time
	webhook *channel
	push    *channel
	server  *entity.Server
}

// newEnv connects to INFRALENS_TEST_DSN (a disposable PostgreSQL database:
// the tables used here are emptied) and wires the service with scripted
// channels. Without the variable the test is skipped.
func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("INFRALENS_TEST_DSN")
	if dsn == "" {
		t.Skip("INFRALENS_TEST_DSN not set; skipping PostgreSQL integration test")
	}
	_, file, _, _ := runtime.Caller(0)
	m, err := migrate.New(migrate.MigrateConfig{
		DSN:            dsn,
		Dialector:      "postgres",
		MigrationsPath: filepath.Join(filepath.Dir(file), "../../../migrations"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	gdb, err := database.Open(dsn, "postgres", "silent")
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec(`TRUNCATE notification_attempts, notification_deliveries, notification_rule_users,
		notification_rule_webhooks, notification_rules, notification_outbox, push_subscriptions, webhooks,
		user_preferences, alert_events, alerts, servers, users RESTART IDENTITY CASCADE`).Error; err != nil {
		t.Fatal(err)
	}
	db := postgres.New(gdb)
	e := &env{
		t:       t,
		gdb:     gdb,
		db:      db,
		now:     t0,
		webhook: &channel{},
		push:    &channel{},
	}
	e.server = &entity.Server{
		Name:              "web-01",
		Host:              "web-01",
		Port:              22,
		Username:          "monitor",
		Tags:              vo.NormalizeTags([]string{"prod"}),
		MonitoringEnabled: true,
		HostKeyStatus:     vo.HostKeyTrusted,
	}
	if err := (postgres.ServerRepository{DB: db}).Create(context.Background(), e.server); err != nil {
		t.Fatal(err)
	}
	e.svc = e.service()
	return e
}

// service wires a Service over the test database, as a process starting
// would: nothing but what is stored carries over.
func (e *env) service() *Service {
	db := e.db
	return &Service{
		Repo:        postgres.DeliveryRepository{DB: db},
		Rules:       postgres.NotificationRuleRepository{DB: db},
		Alerts:      postgres.AlertRepository{DB: db},
		Containers:  postgres.ContainerRepository{DB: db},
		Webhooks:    postgres.WebhookRepository{DB: db},
		Users:       postgres.UserRepository{DB: db},
		Push:        postgres.PushRepository{DB: db},
		Preferences: postgres.PreferenceRepository{DB: db},
		Mapping:     access.Mapping{access.Viewer: {"viewer"}, access.Operator: {"operator"}, access.Admin: {"admin"}},
		Channels:    map[string]Channel{entity.ChannelWebhook: e.webhook, entity.ChannelPush: e.push},
		Settings:    settings{},
		Tx:          db,
		Events:      nopEvents{},
		Log:         nopLogger{},
		Now:         func() time.Time { return e.now },
	}
}

func (e *env) webhookNamed(name string, enabled bool) uint {
	e.t.Helper()
	w := &entity.Webhook{
		Name:           name,
		URL:            "https://hooks.example.com/" + name,
		Enabled:        enabled,
		Secret:         []byte("s"),
		Headers:        []byte("h"),
		TimeoutSeconds: 5,
		MaxAttempts:    3,
		CreatedAt:      t0,
		UpdatedAt:      t0,
	}
	if err := (postgres.WebhookRepository{DB: e.db}).Create(context.Background(), w); err != nil {
		e.t.Fatal(err)
	}
	return w.ID
}

// user signs a user in with the SSO roles and the given number of browsers
// where they enabled push.
func (e *env) user(name string, browsers int, roles ...string) uint {
	e.t.Helper()
	ctx := context.Background()
	u := &entity.User{
		Issuer:  "https://sso.test",
		Subject: name,
		Name:    name,
		Roles:   entity.Roles(roles),
	}
	if err := (postgres.UserRepository{DB: e.db}).Upsert(ctx, u); err != nil {
		e.t.Fatal(err)
	}
	for i := range browsers {
		s := &entity.PushSubscription{
			UserID:    u.ID,
			TokenHash: []byte(name + string(rune('a'+i))),
			Token:     []byte("sealed"),
			Label:     name,
			CreatedAt: t0,
		}
		if err := (postgres.PushRepository{DB: e.db}).Save(ctx, s); err != nil {
			e.t.Fatal(err)
		}
	}
	return u.ID
}

func (e *env) rule(r entity.NotificationRule) uint {
	e.t.Helper()
	r.Enabled, r.CreatedAt, r.UpdatedAt = true, t0, t0
	if r.MinSeverity == "" {
		r.MinSeverity = vo.SeverityWarning
	}
	if err := (postgres.NotificationRuleRepository{DB: e.db}).Create(context.Background(), &r); err != nil {
		e.t.Fatal(err)
	}
	return r.ID
}

// open opens an alert like the recorder does: the alert, then its event
// (queued in the outbox with it).
func (e *env) open(kind vo.AlertKind, resource string, severity vo.Severity) *entity.Alert {
	e.t.Helper()
	a := &entity.Alert{
		ServerID:   e.server.ID,
		Kind:       kind,
		Resource:   resource,
		Severity:   severity,
		Status:     entity.AlertOpen,
		Value:      91,
		Threshold:  90,
		Message:    "high",
		OpenedAt:   e.now,
		LastSeenAt: e.now,
	}
	if err := (postgres.AlertRepository{DB: e.db}).Create(context.Background(), a); err != nil {
		e.t.Fatal(err)
	}
	e.event(a, entity.AlertEventOpened)
	return a
}

// change records a transition of an open alert (escalated, lowered or
// resolved with a resolution).
func (e *env) change(a *entity.Alert, event string, severity vo.Severity, resolution string) {
	e.t.Helper()
	if event == entity.AlertEventResolved {
		at := e.now
		a.Status, a.ResolvedAt, a.Resolution = entity.AlertResolved, &at, resolution
	} else {
		a.Severity = severity
	}
	if err := (postgres.AlertRepository{DB: e.db}).Update(context.Background(), a); err != nil {
		e.t.Fatal(err)
	}
	e.event(a, event)
}

func (e *env) event(a *entity.Alert, event string) {
	e.t.Helper()
	ev := &entity.AlertEvent{
		AlertID:    a.ID,
		Event:      event,
		Severity:   a.Severity,
		Value:      a.Value,
		Threshold:  a.Threshold,
		OccurredAt: e.now,
	}
	if err := (postgres.AlertRepository{DB: e.db}).AddEvent(context.Background(), ev); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) dispatch() int {
	e.t.Helper()
	n, err := e.svc.Dispatch(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) deliveries(f port.DeliveryFilter) []entity.NotificationDelivery {
	e.t.Helper()
	res, err := e.svc.Search(context.Background(), f, pagination.Page{
		Number:  1,
		PerPage: 100,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	slices.Reverse(res.Data) // oldest first
	return res.Data
}

// byTarget lists the deliveries as "target event [rule ids]".
func byTarget(list []entity.NotificationDelivery) map[string][]uint {
	out := map[string][]uint{}
	for _, d := range list {
		var ids []uint
		for _, r := range d.Rules {
			ids = append(ids, r.ID)
		}
		out[d.Target+" "+d.EventType] = ids
	}
	return out
}

func TestDispatch_OneDeliveryPerDestinationEvenAcrossRules(t *testing.T) {
	e := newEnv(t)
	chat, pager, off := e.webhookNamed("chat", true), e.webhookNamed("pager", true), e.webhookNamed("off", false)
	ana := e.user("ana", 2, "admin")
	bruno := e.user("bruno", 1, "viewer")
	carla := e.user("carla", 1, "unknown-role") // no recognized role: no access, no notifications
	dani := e.user("dani", 0, "admin")          // no browser with push
	a := e.rule(entity.NotificationRule{
		Name:       "A",
		OnOpen:     true,
		WebhookIDs: []uint{chat, pager, off},
		UserIDs:    []uint{ana, carla},
	})
	b := e.rule(entity.NotificationRule{
		Name:       "B",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
		UserIDs:    []uint{ana, bruno, dani},
	})
	alert := e.open(vo.AlertCPU, "", vo.SeverityWarning)

	if n := e.dispatch(); n != 5 {
		t.Fatalf("created %d deliveries, want 5", n)
	}
	got := byTarget(e.deliveries(port.DeliveryFilter{}))
	want := map[string][]uint{
		"webhook:1 alert.opened": {a, b}, "webhook:2 alert.opened": {a},
		"push:1 alert.opened": {a, b}, "push:2 alert.opened": {a, b}, "push:3 alert.opened": {b},
	}
	if len(got) != len(want) {
		t.Fatalf("deliveries %v, want %v", got, want)
	}
	for k, ids := range want {
		if !slices.Equal(got[k], ids) {
			t.Fatalf("%s: rules %v, want %v (all: %v)", k, got[k], ids, got)
		}
	}

	// The same event queued again (a crash before its outbox row was
	// removed) creates nothing new.
	var eventID uint64
	if err := e.gdb.Raw(`SELECT id FROM alert_events WHERE alert_id = ?`, alert.ID).Scan(&eventID).Error; err != nil {
		t.Fatal(err)
	}
	if err := e.gdb.Exec(`INSERT INTO notification_outbox (alert_event_id, created_at) VALUES (?, now())`, eventID).Error; err != nil {
		t.Fatal(err)
	}
	if n := e.dispatch(); n != 0 {
		t.Fatalf("replayed event created %d deliveries", n)
	}

	// The webhook payload carries the event, the alert, the server and the
	// rules; the push notice stays generic.
	list := e.deliveries(port.DeliveryFilter{Channel: entity.ChannelWebhook})
	d, err := e.svc.GetByID(context.Background(), list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var env notification.Envelope
	var data notification.AlertData
	env.Data = &data
	if err := json.Unmarshal(d.Delivery.Payload, &env); err != nil {
		t.Fatal(err)
	}
	if env.Type != notification.EventAlertOpened || env.ID == "" || data.Server.Name != "web-01" ||
		data.CorrelationID != notification.CorrelationID(alert.ID) || len(data.Rules) != 2 || data.Alert.Value != 91 {
		t.Fatalf("webhook payload: %+v %+v", env, data)
	}
	pushes := e.deliveries(port.DeliveryFilter{Channel: entity.ChannelPush})
	var notice notification.PushNotice
	if err := json.Unmarshal(mustGet(t, e, pushes[0].ID).Payload, &notice); err != nil {
		t.Fatal(err)
	}
	if notice.URL != notification.AlertLink(alert.ID) || notice.Tag != notification.CorrelationID(alert.ID) || json.Valid([]byte(notice.Body)) {
		t.Fatalf("push notice: %+v", notice)
	}
}

func mustGet(t *testing.T, e *env, id uint64) entity.NotificationDelivery {
	t.Helper()
	d, err := e.svc.GetByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.Delivery
}

func TestDispatch_ImprovementsGoWhereTheProblemWent(t *testing.T) {
	e := newEnv(t)
	chat, pager := e.webhookNamed("chat", true), e.webhookNamed("pager", true)
	e.rule(entity.NotificationRule{
		Name:        "critical only",
		MinSeverity: vo.SeverityCritical,
		OnOpen:      true,
		OnRecovery:  true,
		WebhookIDs:  []uint{chat},
	})
	e.rule(entity.NotificationRule{
		Name:       "everything",
		OnOpen:     true,
		OnChange:   true,
		OnRecovery: true,
		WebhookIDs: []uint{pager},
	})

	cpu := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	e.change(cpu, entity.AlertEventEscalated, vo.SeverityCritical, "")
	e.dispatch()
	e.change(cpu, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.dispatch()
	got := byTarget(e.deliveries(port.DeliveryFilter{AlertID: &cpu.ID}))
	for _, k := range []string{"webhook:2 alert.opened", "webhook:1 alert.escalated", "webhook:2 alert.escalated",
		"webhook:1 alert.resolved", "webhook:2 alert.resolved"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("missing %s in %v", k, got)
		}
	}
	if _, ok := got["webhook:1 alert.opened"]; ok || len(got) != 5 {
		t.Fatalf("the critical-only rule heard of a warning: %v", got)
	}

	// A warning that recovers never reached "critical only": neither does
	// its recovery.
	mem := e.open(vo.AlertMemory, "", vo.SeverityWarning)
	e.dispatch()
	e.change(mem, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.dispatch()
	if got := byTarget(e.deliveries(port.DeliveryFilter{AlertID: &mem.ID})); len(got) != 2 ||
		got["webhook:2 alert.resolved"] == nil {
		t.Fatalf("warning that recovered: %v", got)
	}

	// An alert closed because its monitoring stopped is no recovery.
	disk := e.open(vo.AlertDisk, "/", vo.SeverityCritical)
	e.dispatch()
	e.change(disk, entity.AlertEventResolved, "", entity.ResolutionMonitoringStopped)
	e.dispatch()
	for k := range byTarget(e.deliveries(port.DeliveryFilter{AlertID: &disk.ID})) {
		if k == "webhook:1 alert.resolved" || k == "webhook:2 alert.resolved" {
			t.Fatalf("monitoring stopped was notified: %s", k)
		}
	}
}

func TestDispatch_CooldownHoldsBackTheSameConditionOpeningAgain(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:            "flapping guard",
		OnOpen:          true,
		CooldownSeconds: 600,
		WebhookIDs:      []uint{chat},
	})

	first := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	e.change(first, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.now = e.now.Add(time.Minute)
	second := e.open(vo.AlertCPU, "", vo.SeverityWarning) // opens again a minute later
	e.dispatch()
	e.open(vo.AlertMemory, "", vo.SeverityWarning) // another condition
	e.dispatch()
	e.change(second, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.now = e.now.Add(10 * time.Minute)
	e.open(vo.AlertCPU, "", vo.SeverityWarning) // past the cooldown
	e.dispatch()
	opened := e.deliveries(port.DeliveryFilter{})
	var kinds []vo.AlertKind
	for _, d := range opened {
		kinds = append(kinds, d.Kind)
	}
	if !slices.Equal(kinds, []vo.AlertKind{vo.AlertCPU, vo.AlertMemory, vo.AlertCPU}) {
		t.Fatalf("notified openings: %v", kinds)
	}
}

func TestDispatch_StormGuardSuppressesAndSendsOneNotice(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "disks",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	for i := range notification.StormLimit + 2 {
		e.open(vo.AlertDisk, "/data"+string(rune('a'+i)), vo.SeverityWarning)
	}
	e.dispatch()
	count := map[string]int{}
	for _, d := range e.deliveries(port.DeliveryFilter{}) {
		count[d.EventType+" "+d.Status]++
	}
	if count["alert.opened pending"] != notification.StormLimit || count["alert.opened suppressed"] != 2 ||
		count["notifications.suppressed pending"] != 1 {
		t.Fatalf("storm: %v", count)
	}
}

func TestDispatch_StormGuardNeverHoldsBackGoodNews(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "disks",
		OnOpen:     true,
		OnRecovery: true,
		WebhookIDs: []uint{chat},
	})
	var alerts []*entity.Alert
	for i := range notification.StormLimit + 1 {
		alerts = append(alerts, e.open(vo.AlertDisk, "/data"+string(rune('a'+i)), vo.SeverityWarning))
	}
	e.dispatch()
	for _, a := range alerts { // everything recovers in the same window
		e.change(a, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	}
	e.dispatch()
	count := map[string]int{}
	for _, d := range e.deliveries(port.DeliveryFilter{}) {
		count[d.EventType+" "+d.Status]++
	}
	// Every opening that went out gets its recovery; the held-back one gets none.
	if count["alert.resolved pending"] != notification.StormLimit || count["alert.resolved suppressed"] != 0 ||
		count["alert.opened suppressed"] != 1 {
		t.Fatalf("recoveries in a storm: %v", count)
	}
}

func TestDispatch_GoodNewsDoesNotUseUpTheStormBudget(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "disks",
		OnOpen:     true,
		OnRecovery: true,
		WebhookIDs: []uint{chat},
	})
	half := notification.StormLimit / 2
	var first []*entity.Alert
	for i := range half {
		first = append(first, e.open(vo.AlertDisk, "/a"+string(rune('a'+i)), vo.SeverityWarning))
	}
	e.dispatch()
	for _, a := range first {
		e.change(a, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	}
	e.dispatch()
	for i := range half {
		e.open(vo.AlertDisk, "/b"+string(rune('a'+i)), vo.SeverityWarning)
	}
	e.dispatch()
	for _, d := range e.deliveries(port.DeliveryFilter{}) {
		if d.Status == entity.DeliverySuppressed {
			t.Fatalf("recoveries counted against the window: %+v", d)
		}
	}
}

func TestDispatch_CooldownCoversAnEscalationIntoTheRange(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:            "critical only",
		MinSeverity:     vo.SeverityCritical,
		OnOpen:          true,
		CooldownSeconds: 600,
		WebhookIDs:      []uint{chat},
	})
	cpu := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	flap := func() {
		e.change(cpu, entity.AlertEventEscalated, vo.SeverityCritical, "")
		e.dispatch()
		e.change(cpu, entity.AlertEventLowered, vo.SeverityWarning, "")
		e.dispatch()
	}
	flap() // becomes critical: the rule's opening
	e.now = e.now.Add(time.Minute)
	flap() // critical again a minute later: held back
	e.now = e.now.Add(10 * time.Minute)
	flap() // past the cooldown
	if n := len(e.deliveries(port.DeliveryFilter{})); n != 2 {
		t.Fatalf("notified %d escalations into the range, want 2", n)
	}
}

func TestDispatch_WebhookAttemptsStayWithinTheGlobalLimit(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	// Saved with 10 attempts before the global limit went down to 3.
	if err := e.gdb.Exec(`UPDATE webhooks SET max_attempts = 10 WHERE id = ?`, chat).Error; err != nil {
		t.Fatal(err)
	}
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	if d := e.deliveries(port.DeliveryFilter{})[0]; d.MaxAttempts != 3 {
		t.Fatalf("max attempts %d, want the global 3", d.MaxAttempts)
	}
}

func TestDispatch_OnlyUsersWhoMayAndWantIt(t *testing.T) {
	e := newEnv(t)
	ana := e.user("ana", 1, "operator")
	bruno := e.user("bruno", 1, "admin")
	carla := e.user("carla", 1) // signed in once, no roles now
	ctx := context.Background()
	// Bruno chose critical alerts only, without recoveries.
	prefs := port.Preferences{notification.PrefPushMinSeverity: json.RawMessage(`"critical"`),
		notification.PrefPushRecoveries: json.RawMessage(`"off"`)}
	if err := (postgres.PreferenceRepository{DB: e.db}).Save(ctx, bruno, prefs, t0); err != nil {
		t.Fatal(err)
	}
	e.rule(entity.NotificationRule{
		Name:       "team",
		OnOpen:     true,
		OnChange:   true,
		OnRecovery: true,
		UserIDs:    []uint{ana, bruno, carla},
	})

	cpu := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	e.change(cpu, entity.AlertEventEscalated, vo.SeverityCritical, "")
	e.dispatch()
	e.change(cpu, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.dispatch()
	got := byTarget(e.deliveries(port.DeliveryFilter{}))
	want := []string{"push:1 alert.opened", "push:1 alert.escalated", "push:2 alert.escalated", "push:1 alert.resolved"}
	if len(got) != len(want) {
		t.Fatalf("deliveries %v, want %v", got, want)
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Fatalf("missing %s in %v", k, got)
		}
	}
}

func TestSend_RetriesTransientFailuresWithBackoffUntilExhausted(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true) // 3 attempts
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	e.webhook.outcomes = []port.SendResult{{
		Outcome: port.SendFailed,
		Status:  503,
		Error:   "HTTP 503",
	}}
	ctx := context.Background()

	if err := e.svc.SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	d := e.deliveries(port.DeliveryFilter{})[0]
	if d.Status != entity.DeliveryPending || d.Attempts != 1 || !d.NextAttemptAt.After(t0.Add(notification.RetryFloor-time.Nanosecond)) {
		t.Fatalf("after a transient failure: %+v", d)
	}
	if err := e.svc.SendDue(ctx); err != nil || e.webhook.count() != 1 {
		t.Fatalf("retried before its time: %v, %d sends", err, e.webhook.count())
	}
	for range 2 {
		e.now = e.now.Add(time.Hour)
		if err := e.svc.SendDue(ctx); err != nil {
			t.Fatal(err)
		}
	}
	d = e.deliveries(port.DeliveryFilter{})[0]
	attempts, _ := e.svc.Repo.Attempts(ctx, d.ID)
	if d.Status != entity.DeliveryExhausted || d.Attempts != 3 || len(attempts) != 3 || d.CompletedAt == nil ||
		d.LastError != "HTTP 503" || e.webhook.count() != 3 {
		t.Fatalf("after the last attempt: %+v, %d attempts", d, len(attempts))
	}
}

func TestSend_PermanentFailureIsNotRetried(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	e.webhook.outcomes = []port.SendResult{{
		Outcome: port.SendRejected,
		Status:  400,
		Error:   "HTTP 400",
	}}
	if err := e.svc.SendDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Hour)
	if err := e.svc.SendDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := e.deliveries(port.DeliveryFilter{})[0]; d.Status != entity.DeliveryFailed || d.Attempts != 1 || e.webhook.count() != 1 {
		t.Fatalf("permanent failure: %+v, %d sends", d, e.webhook.count())
	}
}

func TestSend_ResumesAfterTheProcessStoppedMidAttempt(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	ctx := context.Background()
	// A previous process claimed it and died before recording the attempt.
	if claimed, err := e.svc.Repo.ClaimDue(ctx, t0, t0.Add(time.Minute), 10); err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v %+v", err, claimed)
	}
	e.now = t0.Add(30 * time.Second)
	if err := e.svc.SendDue(ctx); err != nil || e.webhook.count() != 0 {
		t.Fatalf("sent while another process held it: %v", err)
	}
	e.now = t0.Add(5 * time.Minute) // the lease ran out
	if err := e.svc.SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	if d := e.deliveries(port.DeliveryFilter{})[0]; d.Status != entity.DeliveryAccepted || d.Attempts != 2 || e.webhook.count() != 1 {
		t.Fatalf("after the restart: %+v", d)
	}
}

func TestSend_KeepsTheOrderOfOneAlertPerDestination(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		OnRecovery: true,
		WebhookIDs: []uint{chat},
	})
	cpu := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	e.change(cpu, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.dispatch()
	// The opening fails once; its recovery must wait for it.
	e.webhook.outcomes = []port.SendResult{{
		Outcome: port.SendFailed,
		Status:  503,
		Error:   "HTTP 503",
	}, {
		Outcome: port.SendAccepted,
		Status:  204,
	}}
	ctx := context.Background()
	if err := e.svc.SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Hour)
	if err := e.svc.SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, d := range e.webhook.sent {
		order = append(order, d.EventType)
	}
	if !slices.Equal(order, []string{"alert.opened", "alert.opened", "alert.resolved"}) {
		t.Fatalf("sent in order %v", order)
	}
}

func TestSend_AStopDoesNotSpendAnAttempt(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	stopping, stop := context.WithCancel(context.Background())
	e.webhook.during = stop // the API stops while the request is in flight
	e.webhook.outcomes = []port.SendResult{{
		Outcome: port.SendFailed,
		Error:   "cancelled",
	}}
	if err := e.svc.SendDue(stopping); err != nil {
		t.Fatal(err)
	}
	d := e.deliveries(port.DeliveryFilter{})[0]
	attempts, _ := e.svc.Repo.Attempts(context.Background(), d.ID)
	if d.Status != entity.DeliveryPending || d.Attempts != 0 || len(attempts) != 0 {
		t.Fatalf("after a stop: %+v, %d attempts", d, len(attempts))
	}

	e.webhook.during, e.webhook.outcomes = nil, nil
	if err := e.service().SendDue(context.Background()); err != nil { // after the restart
		t.Fatal(err)
	}
	if d := e.deliveries(port.DeliveryFilter{})[0]; d.Status != entity.DeliveryAccepted || d.Attempts != 1 {
		t.Fatalf("after the restart: %+v", d)
	}
}

func TestSend_AnInterruptedLastAttemptEndsExhausted(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true) // 3 attempts
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	ctx := context.Background()
	for range 3 { // three processes each died mid-attempt
		if claimed, err := e.svc.Repo.ClaimDue(ctx, e.now, e.now.Add(time.Minute), 10); err != nil || len(claimed) != 1 {
			t.Fatalf("claim: %v %+v", err, claimed)
		}
		e.now = e.now.Add(2 * time.Minute)
	}
	if err := e.svc.SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	d := e.deliveries(port.DeliveryFilter{})[0]
	attempts, _ := e.svc.Repo.Attempts(ctx, d.ID)
	if d.Status != entity.DeliveryExhausted || d.Attempts != 3 || len(attempts) != 1 || attempts[0].Number != 3 ||
		attempts[0].Error != "attempt interrupted" || e.webhook.count() != 0 {
		t.Fatalf("interrupted last attempt: %+v, attempts %+v", d, attempts)
	}
}

func TestRetention_KeepsTheDeliveriesOfOpenAlerts(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		OnRecovery: true,
		WebhookIDs: []uint{chat},
	})
	open := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	gone := e.open(vo.AlertMemory, "", vo.SeverityWarning)
	e.dispatch()
	e.change(gone, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	e.dispatch()
	ctx := context.Background()
	if err := e.svc.SendDue(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := e.svc.Repo.DeleteFinishedBefore(ctx, t0.Add(time.Hour))
	left := e.deliveries(port.DeliveryFilter{})
	if err != nil || n != 2 || len(left) != 1 || left[0].AlertID == nil || *left[0].AlertID != open.ID {
		t.Fatalf("retention removed %d (%v), left %+v", n, err, left)
	}
}

func TestDispatch_SurvivesARestartBeforeDispatch(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:       "r",
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning) // queued; the process stops here
	if n, err := e.service().Dispatch(context.Background()); err != nil || n != 1 {
		t.Fatalf("after the restart: %d %v", n, err)
	}
}

func TestRemind_GoesOnAfterASuppressedReminder(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:          "cpu",
		Kinds:         entity.JSONList[vo.AlertKind]{vo.AlertCPU},
		OnOpen:        true,
		RepeatSeconds: 900,
		WebhookIDs:    []uint{chat},
	})
	e.rule(entity.NotificationRule{
		Name:       "disks",
		Kinds:      entity.JSONList[vo.AlertKind]{vo.AlertDisk},
		OnOpen:     true,
		WebhookIDs: []uint{chat},
	})
	e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	ctx := context.Background()
	remind := func(at time.Duration) {
		e.now = t0.Add(at)
		if err := e.svc.Remind(ctx); err != nil {
			t.Fatal(err)
		}
	}
	e.now = t0.Add(15 * time.Minute)
	for i := range notification.StormLimit { // the window is already full when the reminder is due
		e.open(vo.AlertDisk, "/d"+string(rune('a'+i)), vo.SeverityWarning)
	}
	e.dispatch()
	remind(15 * time.Minute)
	remind(31 * time.Minute) // the next one, in a new window
	var reminders []string
	for _, d := range e.deliveries(port.DeliveryFilter{}) {
		if d.EventType == notification.EventAlertReminder {
			reminders = append(reminders, d.Status)
		}
	}
	if !slices.Equal(reminders, []string{entity.DeliverySuppressed, entity.DeliveryPending}) {
		t.Fatalf("reminders %v", reminders)
	}
}

func TestRemind_RepeatsWhileTheAlertStaysOpen(t *testing.T) {
	e := newEnv(t)
	chat := e.webhookNamed("chat", true)
	e.rule(entity.NotificationRule{
		Name:          "r",
		OnOpen:        true,
		RepeatSeconds: 900,
		WebhookIDs:    []uint{chat},
	})
	cpu := e.open(vo.AlertCPU, "", vo.SeverityWarning)
	e.dispatch()
	ctx := context.Background()
	remind := func(at time.Duration) int {
		e.now = t0.Add(at)
		if err := e.svc.Remind(ctx); err != nil {
			t.Fatal(err)
		}
		return len(e.deliveries(port.DeliveryFilter{}))
	}
	if n := remind(10 * time.Minute); n != 1 {
		t.Fatalf("reminded too soon: %d", n)
	}
	if n := remind(16 * time.Minute); n != 2 {
		t.Fatalf("no reminder after 15 minutes: %d", n)
	}
	if n := remind(17 * time.Minute); n != 2 {
		t.Fatalf("reminded twice: %d", n)
	}
	if last := e.deliveries(port.DeliveryFilter{})[1]; last.EventType != notification.EventAlertReminder {
		t.Fatalf("reminder type: %+v", last)
	}
	e.change(cpu, entity.AlertEventResolved, "", entity.ResolutionRecovered)
	if n := remind(time.Hour); n != 2 {
		t.Fatalf("reminded of a resolved alert: %d", n)
	}
}
