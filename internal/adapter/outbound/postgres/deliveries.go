package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/raykavin/gobox/pagination"
	"gorm.io/gorm/clause"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// DeliveryRepository implements port.DeliveryRepository.
type DeliveryRepository struct{ *DB }

var _ port.DeliveryRepository = DeliveryRepository{}

// ruleFilter is the JSONB containment that finds a rule in deliveries.rules.
func ruleFilter(ruleID uint) string { return fmt.Sprintf(`[{"id":%d}]`, ruleID) }

func (r DeliveryRepository) ClaimOutbox(ctx context.Context, limit int) ([]port.OutboxItem, error) {
	var rows []outboxRow
	err := r.conn(ctx).Clauses(clause.Locking{
		Strength: "UPDATE",
		Options:  "SKIP LOCKED",
	}).
		Order("id").Limit(limit).Find(&rows).Error
	out := make([]port.OutboxItem, len(rows))
	for i, row := range rows {
		out[i] = port.OutboxItem{
			ID:           row.ID,
			AlertEventID: row.AlertEventID,
		}
	}
	return out, mapErr(err)
}

func (r DeliveryRepository) DeleteOutbox(ctx context.Context, ids []uint64) error {
	if len(ids) == 0 {
		return nil
	}
	return mapErr(r.conn(ctx).Delete(&outboxRow{}, ids).Error)
}

func (r DeliveryRepository) Insert(ctx context.Context, ds []entity.NotificationDelivery) (int, error) {
	if len(ds) == 0 {
		return 0, nil
	}
	res := r.conn(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "delivery_key"}},
		DoNothing: true,
	}).Create(&ds)
	return int(res.RowsAffected), mapErr(res.Error)
}

func (r DeliveryRepository) NotifiedTargets(ctx context.Context, alertID uint) ([]string, error) {
	var out []string
	err := r.conn(ctx).Model(&entity.NotificationDelivery{}).
		Where("alert_id = ? AND status <> ?", alertID, entity.DeliverySuppressed).
		Distinct().Pluck("target", &out).Error
	return out, mapErr(err)
}

func (r DeliveryRepository) RecentForRule(ctx context.Context, ruleID, serverID uint, kind vo.AlertKind, resource string,
	since time.Time) (bool, error) {
	var n int64
	err := r.conn(ctx).Model(&entity.NotificationDelivery{}).
		Where("server_id = ? AND kind = ? AND resource = ? AND event_type IN ? AND status <> ? AND created_at >= ? AND rules @> ?::jsonb",
			serverID, kind, resource, []string{notification.EventAlertOpened, notification.EventAlertEscalated},
			entity.DeliverySuppressed, since, ruleFilter(ruleID)).
		Limit(1).Count(&n).Error
	return n > 0, mapErr(err)
}

func (r DeliveryRepository) CountForTarget(ctx context.Context, target string, from, to time.Time) (int, error) {
	var n int64
	err := r.conn(ctx).Model(&entity.NotificationDelivery{}).
		Where("target = ? AND created_at >= ? AND created_at < ? AND status <> ? AND event_type NOT IN ?",
			target, from, to, entity.DeliverySuppressed,
			[]string{notification.EventSuppressed, notification.EventAlertLowered, notification.EventAlertResolved}).
		Count(&n).Error
	return int(n), mapErr(err)
}

func (r DeliveryRepository) ReminderCandidates(ctx context.Context, ruleID uint, before time.Time) ([]port.ReminderCandidate, error) {
	var out []port.ReminderCandidate
	err := r.conn(ctx).Raw(`SELECT d.alert_id, max(d.created_at) AS last
		FROM notification_deliveries d JOIN alerts a ON a.id = d.alert_id
		WHERE a.status = ? AND (d.status <> ? OR d.event_type = ?) AND d.rules @> ?::jsonb
		GROUP BY d.alert_id HAVING max(d.created_at) <= ?`,
		entity.AlertOpen, entity.DeliverySuppressed, notification.EventAlertReminder, ruleFilter(ruleID), before).
		Scan(&out).Error
	return out, mapErr(err)
}

func (r DeliveryRepository) ClaimDue(ctx context.Context, now, leaseUntil time.Time, limit int) ([]entity.NotificationDelivery, error) {
	var out []entity.NotificationDelivery
	// The NOT EXISTS keeps one alert's deliveries to one destination in
	// order: a recovery waits while its opening is still being retried.
	err := r.conn(ctx).Raw(`UPDATE notification_deliveries
		SET status = ?, lease_until = ?, attempts = attempts + 1, updated_at = ?
		WHERE id IN (SELECT d.id FROM notification_deliveries d
			WHERE ((d.status = ? AND d.next_attempt_at <= ?) OR (d.status = ? AND d.lease_until <= ?))
			AND NOT EXISTS (SELECT 1 FROM notification_deliveries o
				WHERE o.alert_id = d.alert_id AND o.target = d.target AND o.id < d.id AND o.status IN (?, ?))
			ORDER BY d.next_attempt_at, d.id LIMIT ? FOR UPDATE SKIP LOCKED)
		RETURNING *`,
		entity.DeliveryProcessing, leaseUntil, now, entity.DeliveryPending, now, entity.DeliveryProcessing, now,
		entity.DeliveryPending, entity.DeliveryProcessing, limit).
		Scan(&out).Error
	return out, mapErr(err)
}

// Release returns a claimed delivery whose attempt a stop cut short:
// pending and due again, the attempt not counted.
func (r DeliveryRepository) Release(ctx context.Context, id uint64, now time.Time) error {
	return mapErr(r.conn(ctx).Exec(`UPDATE notification_deliveries
		SET status = ?, attempts = attempts - 1, lease_until = NULL, updated_at = ?
		WHERE id = ? AND status = ?`,
		entity.DeliveryPending, now, id, entity.DeliveryProcessing).Error)
}

func (r DeliveryRepository) Finish(ctx context.Context, d *entity.NotificationDelivery, a *entity.NotificationAttempt) error {
	return r.RunInTransaction(ctx, func(ctx context.Context) error {
		if a != nil {
			if err := r.conn(ctx).Create(a).Error; err != nil {
				return mapErr(err)
			}
		}
		return mapErr(r.conn(ctx).Model(d).
			Select("status", "attempts", "next_attempt_at", "lease_until", "last_status", "last_error", "updated_at", "completed_at").
			Updates(d).Error)
	})
}

func (r DeliveryRepository) Search(ctx context.Context, f port.DeliveryFilter, page pagination.Page) (pagination.Result[entity.NotificationDelivery], error) {
	page = normalize(page)
	q := r.conn(ctx).Model(&entity.NotificationDelivery{}).Omit("payload")
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Channel != "" {
		q = q.Where("channel = ?", f.Channel)
	}
	if f.AlertID != nil {
		q = q.Where("alert_id = ?", *f.AlertID)
	}
	if f.Query != "" {
		t := likeTerm(f.Query)
		q = q.Where("(server_name ILIKE ?"+likeEscape+" OR destination ILIKE ?"+likeEscape+" OR rules::text ILIKE ?"+likeEscape+")", t, t, t)
	}
	var list []entity.NotificationDelivery
	var total int64
	sorts := []pagination.Sort{{
		Field:     "created_at",
		Direction: pagination.Desc,
	}, {
		Field:     "id",
		Direction: pagination.Desc,
	}}
	if err := q.Scopes(pagination.Scope(pagination.NewQuery(page, nil, sorts), &total)).Find(&list).Error; err != nil {
		return pagination.Result[entity.NotificationDelivery]{}, mapErr(err)
	}
	return pagination.NewResult(list, int(total), page), nil
}

func (r DeliveryRepository) GetByID(ctx context.Context, id uint64) (*entity.NotificationDelivery, error) {
	var d entity.NotificationDelivery
	if err := r.conn(ctx).First(&d, id).Error; err != nil {
		return nil, mapErr(err)
	}
	return &d, nil
}

func (r DeliveryRepository) Attempts(ctx context.Context, deliveryID uint64) ([]entity.NotificationAttempt, error) {
	var out []entity.NotificationAttempt
	err := r.conn(ctx).Where("delivery_id = ?", deliveryID).Order("number, id").Find(&out).Error
	return out, mapErr(err)
}

func (r DeliveryRepository) DeleteFinishedBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	// Deliveries of an alert still open stay: they route its recovery and
	// time its reminders.
	return deleteInBatches(ctx, r.DB, "notification_deliveries",
		"status IN ('accepted', 'failed', 'exhausted', 'suppressed') AND created_at < ? AND NOT EXISTS "+
			"(SELECT 1 FROM alerts a WHERE a.id = notification_deliveries.alert_id AND a.status = 'open')", cutoff)
}
