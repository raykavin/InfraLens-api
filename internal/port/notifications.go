package port

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// SendOutcome classifies one attempt to deliver a notification.
type SendOutcome string

// Outcomes of one delivery attempt. Accepted means the webhook or the push
// service took the message; it is not proof that anyone read or saw it.
const (
	SendAccepted SendOutcome = "accepted" // 2xx
	SendFailed   SendOutcome = "failed"   // transient (timeout, connection, 408, 429, 5xx): worth retrying
	SendRejected SendOutcome = "rejected" // permanent: other statuses, redirects, invalid request
	SendBlocked  SendOutcome = "blocked"  // the destination address is not allowed by the network policy
)

// SendResult is what one attempt produced. Error and Response never carry
// the destination URL (it may hold credentials), secrets or the request.
type SendResult struct {
	Outcome    SendOutcome
	Status     int // HTTP status; 0 without a response
	Duration   time.Duration
	Error      string        // short reason when not accepted
	Response   string        // start of the response body, printable text only
	RetryAfter time.Duration // asked by the destination (429/503); 0 if not
	Gone       bool          // for push: the token is no longer registered
}

// WebhookRequest is one signed POST to a webhook.
type WebhookRequest struct {
	URL        string
	Secret     []byte            // HMAC-SHA256 key
	Headers    map[string]string // extra headers, already validated
	Event      string            // event type, also sent in a header
	DeliveryID string            // the same on every retry of one delivery
	Body       []byte
	Timeout    time.Duration
}

// WebhookSender posts to webhooks with the network policy applied.
type WebhookSender interface {
	Send(ctx context.Context, r WebhookRequest) SendResult
}

// PushMessage is one push notification, as data only: the browser's
// service worker decides how to show it (a toast in an open page, a system
// notification otherwise).
type PushMessage struct {
	Data    map[string]string
	TTL     time.Duration // how long the push service may keep it for an offline device
	Urgency string        // very-low | low | normal | high
	Topic   string        // a newer message with the same topic replaces an undelivered one
}

// PushSender delivers push notifications to a device's registration token
// (Firebase Cloud Messaging). A token the service no longer knows comes
// back Gone.
type PushSender interface {
	Send(ctx context.Context, token string, msg PushMessage) SendResult
}

// WebhookRepository persists webhooks.
type WebhookRepository interface {
	Create(ctx context.Context, w *entity.Webhook) error
	Update(ctx context.Context, w *entity.Webhook) error
	GetByID(ctx context.Context, id uint) (*entity.Webhook, error)
	// Search matches the query against name, description and URL, by name.
	Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.Webhook], error)
	Delete(ctx context.Context, id uint) error
}

// PushRepository persists the browsers where users enabled push (their
// Firebase registration tokens, encrypted).
type PushRepository interface {
	// Save stores the device and sets s.ID. A known token moves to s.UserID
	// with the new label: a browser belongs to the user who enabled push in
	// it last.
	Save(ctx context.Context, s *entity.PushSubscription) error
	// ListByUser returns the user's subscriptions, oldest first.
	ListByUser(ctx context.Context, userID uint) ([]entity.PushSubscription, error)
	GetByID(ctx context.Context, id uint) (*entity.PushSubscription, error)
	Delete(ctx context.Context, id uint) error
	// DeleteOwnedByHash removes the user's device with that token hash, if
	// any (a token the browser replaced).
	DeleteOwnedByHash(ctx context.Context, userID uint, tokenHash []byte) error
	// RecordResult notes the outcome of a send; an empty errMsg is a success.
	RecordResult(ctx context.Context, id uint, at time.Time, errMsg string) error
}

// NotificationRuleRepository persists rules with their N:N associations
// (WebhookIDs, UserIDs).
type NotificationRuleRepository interface {
	// Create and Update save the associations with the rule; Update
	// replaces them.
	Create(ctx context.Context, r *entity.NotificationRule) error
	Update(ctx context.Context, r *entity.NotificationRule) error
	// GetByID loads the rule with its associations.
	GetByID(ctx context.Context, id uint) (*entity.NotificationRule, error)
	// Search matches the query against name and description, by name;
	// rules come with their associations.
	Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.NotificationRule], error)
	Delete(ctx context.Context, id uint) error
	// ListEnabled returns the enabled rules with their associations.
	ListEnabled(ctx context.Context) ([]entity.NotificationRule, error)
}

// OutboxItem is one alert event waiting to be dispatched.
type OutboxItem struct {
	ID           uint64
	AlertEventID uint64
}

// DeliveryFilter narrows a delivery search.
type DeliveryFilter struct {
	Status  string
	Channel string
	Query   string // matches server, destination and rule names
	AlertID *uint
}

// ReminderCandidate is an open alert a rule notified, last at Last.
type ReminderCandidate struct {
	AlertID uint
	Last    time.Time
}

// DeliveryRepository holds the notification outbox and the deliveries.
type DeliveryRepository interface {
	// ClaimOutbox locks up to limit outbox rows, skipping rows another
	// transaction holds; call it in the transaction that dispatches them
	// and deletes them (DeleteOutbox).
	ClaimOutbox(ctx context.Context, limit int) ([]OutboxItem, error)
	DeleteOutbox(ctx context.Context, ids []uint64) error
	// Insert creates the deliveries whose DeliveryKey is new (the others
	// already exist) and returns how many it created.
	Insert(ctx context.Context, ds []entity.NotificationDelivery) (int, error)
	// NotifiedTargets lists the targets that got a delivery of the alert
	// (suppressed ones excluded).
	NotifiedTargets(ctx context.Context, alertID uint) ([]string, error)
	// RecentForRule reports whether the rule sent an opening or an
	// escalation of the condition (server, kind, resource) at or after since.
	RecentForRule(ctx context.Context, ruleID, serverID uint, kind vo.AlertKind, resource string, since time.Time) (bool, error)
	// CountForTarget counts the problem notifications (openings,
	// escalations, reminders) of the target created in [from, to);
	// suppressed ones, storm notices and improvements excluded.
	CountForTarget(ctx context.Context, target string, from, to time.Time) (int, error)
	// ReminderCandidates lists the alerts still open that the rule
	// notified, whose last notification (a suppressed reminder included,
	// so a full window doesn't stop them) is at or before before.
	ReminderCandidates(ctx context.Context, ruleID uint, before time.Time) ([]ReminderCandidate, error)
	// ClaimDue takes up to limit due deliveries (pending and due, or
	// processing past their lease after a crash), marks them processing
	// until leaseUntil, counts the attempt and returns them. A delivery
	// waits while an older one of the same alert to the same target is
	// pending or processing, so each destination gets an alert's
	// notifications in order.
	ClaimDue(ctx context.Context, now, leaseUntil time.Time, limit int) ([]entity.NotificationDelivery, error)
	// Release returns a claimed delivery whose attempt a stop cut short:
	// pending and due again, the attempt not counted.
	Release(ctx context.Context, id uint64, now time.Time) error
	// Finish stores an attempt and the delivery's resulting state.
	Finish(ctx context.Context, d *entity.NotificationDelivery, a *entity.NotificationAttempt) error
	Search(ctx context.Context, f DeliveryFilter, page pagination.Page) (pagination.Result[entity.NotificationDelivery], error)
	GetByID(ctx context.Context, id uint64) (*entity.NotificationDelivery, error)
	Attempts(ctx context.Context, deliveryID uint64) ([]entity.NotificationAttempt, error)
	// DeleteFinishedBefore removes the finished deliveries created before
	// cutoff, with their attempts; pending ones and those of alerts still
	// open (they route the recovery and time the reminders) are kept.
	DeleteFinishedBefore(ctx context.Context, cutoff time.Time) (int64, error)
}
