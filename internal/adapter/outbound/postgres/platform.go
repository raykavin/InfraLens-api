package postgres

import (
	"context"
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

// PlatformReader implements port.PlatformReader with small aggregates over
// indexed columns.
type PlatformReader struct{ *DB }

var _ port.PlatformReader = PlatformReader{}

func (r PlatformReader) NotificationQueue(ctx context.Context, overdueBefore time.Time) (port.NotificationQueue, error) {
	var res struct {
		Outbox       int
		OutboxOldest *time.Time
		Queued       int
		Overdue      int
	}
	// The queue reads go through the partial index on next_attempt_at.
	err := r.conn(ctx).Raw(`SELECT
		(SELECT count(*) FROM notification_outbox) AS outbox,
		(SELECT min(created_at) FROM notification_outbox) AS outbox_oldest,
		(SELECT count(*) FROM notification_deliveries WHERE status IN ('pending', 'processing')) AS queued,
		(SELECT count(*) FROM notification_deliveries WHERE status IN ('pending', 'processing')
			AND next_attempt_at < ?) AS overdue`, overdueBefore).Scan(&res).Error
	if err != nil {
		return port.NotificationQueue{}, mapErr(err)
	}
	return port.NotificationQueue{
		Outbox:       res.Outbox,
		OutboxOldest: res.OutboxOldest,
		Queued:       res.Queued,
		Overdue:      res.Overdue,
	}, nil
}

func (r PlatformReader) DeliveriesSince(ctx context.Context, since time.Time) ([]port.DeliveryCount, error) {
	var rows []port.DeliveryCount
	err := r.conn(ctx).Raw(`SELECT channel, status, count(*) AS n FROM notification_deliveries
		WHERE created_at >= ? GROUP BY channel, status`, since).Scan(&rows).Error
	return rows, mapErr(err)
}

func (r PlatformReader) AuditFailuresSince(ctx context.Context, since time.Time, limit int) (port.AuditFailureCounts, error) {
	var rows []struct {
		Operation string
		N         int
		LastAt    time.Time
		Total     int
	}
	// The range on occurred_at uses its index; failures are few. The window
	// sum runs before LIMIT: the total of every operation.
	err := r.conn(ctx).Raw(`SELECT operation, count(*) AS n, max(occurred_at) AS last_at,
		sum(count(*)) OVER () AS total FROM audit_events
		WHERE occurred_at >= ? AND result = 'failure'
		GROUP BY operation ORDER BY n DESC, operation LIMIT ?`, since, limit).Scan(&rows).Error
	if err != nil {
		return port.AuditFailureCounts{}, mapErr(err)
	}
	res := port.AuditFailureCounts{Operations: make([]port.OperationCount, 0, len(rows))}
	for _, x := range rows {
		res.Total = x.Total
		res.Operations = append(res.Operations, port.OperationCount{
			Operation: x.Operation,
			N:         x.N,
			LastAt:    x.LastAt,
		})
	}
	return res, nil
}

func (r PlatformReader) Sessions(ctx context.Context, now time.Time) (port.SessionCounts, error) {
	var res port.SessionCounts
	err := r.conn(ctx).Raw(`SELECT
		(SELECT count(*) FROM auth_sessions WHERE expires_at > ?) AS active,
		(SELECT count(*) FROM users WHERE locked_until > ? AND disabled_at IS NULL) AS locked_accounts,
		NOT EXISTS (SELECT 1 FROM users WHERE password_hash <> '') AS setup_required`, now, now).Scan(&res).Error
	return res, mapErr(err)
}
