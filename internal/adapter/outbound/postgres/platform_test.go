package postgres

import (
	"context"
	"testing"
	"time"
)

func TestPlatformReader_CountsQueueDeliveriesAuditAndSessions(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	g := db.conn(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := g.Exec(sql, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM auth_sessions`)

	// The outbox references alert events: one alert, two waiting events.
	srv := seedServer(t, db, "web-01")
	exec(`INSERT INTO alerts (server_id, kind, resource, severity, status, value, threshold, message, opened_at, last_seen_at)
		VALUES (?, 'cpu', '', 'warning', 'open', 90, 85, 'cpu', ?, ?)`, srv.ID, now, now)
	exec(`INSERT INTO alert_events (alert_id, event, severity, value, threshold, occurred_at)
		SELECT id, 'opened', 'warning', 90, 85, ? FROM alerts`, now)
	exec(`INSERT INTO alert_events (alert_id, event, severity, value, threshold, occurred_at)
		SELECT id, 'escalated', 'critical', 96, 95, ? FROM alerts`, now)
	exec(`INSERT INTO notification_outbox (alert_event_id, created_at) SELECT id, ?::timestamptz - (id * interval '1 minute') FROM alert_events`, now)

	delivery := func(key, channel, status string, created, due time.Time) {
		t.Helper()
		exec(`INSERT INTO notification_deliveries (delivery_key, public_id, event_type, channel, target, destination,
			payload, status, max_attempts, next_attempt_at, created_at, updated_at)
			VALUES (?, ?, 'alert.opened', ?, 'webhook:1', 'ops', '\x7b7d', ?, 5, ?, ?, ?)`,
			key, key, channel, status, due, created, created)
	}
	delivery("a", "webhook", "accepted", now.Add(-time.Hour), now)
	delivery("b", "webhook", "exhausted", now.Add(-time.Hour), now)
	delivery("c", "push", "pending", now.Add(-10*time.Minute), now.Add(-10*time.Minute)) // overdue
	delivery("d", "webhook", "pending", now, now.Add(time.Minute))                       // retry later
	delivery("e", "webhook", "accepted", now.Add(-48*time.Hour), now)                    // outside the window

	audit := func(op, result string, at time.Time) {
		t.Helper()
		exec(`INSERT INTO audit_events (occurred_at, operation, target_type, result) VALUES (?, ?, 'server', ?)`, at, op, result)
	}
	audit("server.create", "failure", now.Add(-time.Hour))
	audit("server.create", "failure", now.Add(-time.Minute))
	audit("key.install", "failure", now.Add(-2*time.Hour))
	audit("server.update", "success", now)
	audit("server.delete", "failure", now.Add(-48*time.Hour)) // outside the window

	exec(`DELETE FROM users WHERE username IN ('platform-test', 'platform-locked')`)
	exec(`INSERT INTO users (username, name, profile, created_at, updated_at) VALUES ('platform-test', 'Platform Test', 'viewer', ?, ?)`,
		now, now)
	// Locked after wrong passwords, until after now.
	exec(`INSERT INTO users (username, name, profile, locked_until, created_at, updated_at)
		VALUES ('platform-locked', 'Locked', 'viewer', ?, ?, ?)`, now.Add(10*time.Minute), now, now)
	session := func(hash string, expires time.Time) {
		t.Helper()
		exec(`INSERT INTO auth_sessions (token_hash, user_id, created_at, last_seen_at, expires_at)
			SELECT ?, id, ?, ?, ? FROM users WHERE username = 'platform-test'`, []byte(hash), now, now, expires)
	}
	session("s1", now.Add(time.Hour))
	session("s2", now.Add(time.Hour))
	session("s3", now.Add(-time.Hour)) // expired

	r := PlatformReader{db}
	q, err := r.NotificationQueue(ctx, now.Add(-5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if q.Outbox != 2 || q.OutboxOldest == nil || q.Queued != 2 || q.Overdue != 1 {
		t.Fatalf("queue %+v", q)
	}

	counts, err := r.DeliveriesSince(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range counts {
		got[c.Channel+"/"+c.Status] = c.N
	}
	if len(got) != 4 || got["webhook/accepted"] != 1 || got["webhook/exhausted"] != 1 || got["push/pending"] != 1 ||
		got["webhook/pending"] != 1 {
		t.Fatalf("deliveries %v", got)
	}

	af, err := r.AuditFailuresSince(ctx, now.Add(-24*time.Hour), 1)
	if err != nil {
		t.Fatal(err)
	}
	if af.Total != 3 || len(af.Operations) != 1 || af.Operations[0].Operation != "server.create" ||
		af.Operations[0].N != 2 || !af.Operations[0].LastAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("audit failures %+v", af)
	}

	sc, err := r.Sessions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	// No account has a password: the first access is pending.
	if sc.Active != 2 || sc.LockedAccounts != 1 || !sc.SetupRequired {
		t.Fatalf("sessions %+v", sc)
	}
}
