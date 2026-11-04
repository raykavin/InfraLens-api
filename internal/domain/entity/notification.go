package entity

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Webhook is an HTTP destination for notifications.
//
// Secret (the HMAC key) and Headers (custom headers as a {"Name": "value"}
// JSON object) are encrypted with the master key. They never leave the
// backend: presenters must not map them. Webhooks are deleted for good, so
// a deleted secret doesn't linger in the database.
type Webhook struct {
	ID             uint `gorm:"primaryKey"`
	Name           string
	Description    string
	URL            string
	Enabled        bool
	Secret         []byte `json:"-"`
	Headers        []byte `json:"-"`
	TimeoutSeconds int
	MaxAttempts    int
	CreatedAt      time.Time
	UpdatedAt      time.Time
	UpdatedBy      string
}

// PushSubscription is a browser where a user enabled push: its Firebase
// Cloud Messaging registration token, encrypted with the master key (Token)
// and known by its SHA-256 (TokenHash). The token is never returned or
// logged: with the platform's credentials it reaches the browser.
type PushSubscription struct {
	ID            uint `gorm:"primaryKey"`
	UserID        uint
	TokenHash     []byte
	Token         []byte `json:"-"`
	Label         string
	CreatedAt     time.Time
	LastSuccessAt *time.Time
	LastFailureAt *time.Time
	LastError     string
}

// JSONList is a list stored as a JSONB array.
type JSONList[T any] []T

// Value stores the list as a JSON array, never null.
func (l JSONList[T]) Value() (driver.Value, error) {
	if l == nil {
		l = JSONList[T]{}
	}
	b, err := json.Marshal([]T(l))
	return string(b), err
}

// Scan reads a JSON array.
func (l *JSONList[T]) Scan(src any) error {
	var b []byte
	switch v := src.(type) {
	case []byte:
		b = v
	case string:
		b = []byte(v)
	case nil:
		*l = JSONList[T]{}
		return nil
	default:
		return fmt.Errorf("JSONList: unsupported type %T", src)
	}
	var out []T
	if err := json.Unmarshal(b, &out); err != nil {
		return err
	}
	*l = out
	return nil
}

// NotificationRule decides which alert transitions notify which webhooks
// and users. Empty filter lists match everything; Docker filters
// (projects, services, containers) only match container alerts.
type NotificationRule struct {
	ID              uint `gorm:"primaryKey"`
	Name            string
	Description     string
	Enabled         bool
	Kinds           JSONList[vo.AlertKind] `gorm:"type:jsonb"`
	MinSeverity     vo.Severity
	OnOpen          bool
	OnChange        bool // escalated or lowered
	OnRecovery      bool
	ServerIDs       JSONList[uint]   `gorm:"column:server_ids;type:jsonb"`
	Tags            JSONList[string] `gorm:"type:jsonb"`
	ComposeProjects JSONList[string] `gorm:"type:jsonb"`
	Services        JSONList[string] `gorm:"type:jsonb"`
	Containers      JSONList[string] `gorm:"type:jsonb"`
	// CooldownSeconds is the shortest time between two notifications of
	// the same condition (server, kind and resource) opening again.
	CooldownSeconds int
	// RepeatSeconds reminds of an alert still open (0: never).
	RepeatSeconds int
	CreatedAt     time.Time
	UpdatedAt     time.Time
	UpdatedBy     string
	// WebhookIDs and UserIDs are the N:N associations, saved and loaded
	// with the rule by the repository.
	WebhookIDs []uint `gorm:"-"`
	UserIDs    []uint `gorm:"-"`
}

// RuleRef names a rule in a delivery's history.
type RuleRef struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
}

// Delivery statuses. Accepted means the webhook or the push service took
// the message, never that anyone read or saw it.
const (
	DeliveryPending    = "pending"
	DeliveryProcessing = "processing"
	DeliveryAccepted   = "accepted"
	DeliveryFailed     = "failed"     // permanent error: not retried
	DeliveryExhausted  = "exhausted"  // transient errors until the last attempt
	DeliverySuppressed = "suppressed" // not sent: too many at once for the destination
)

// Delivery channels.
const (
	ChannelWebhook = "webhook"
	ChannelPush    = "push"
)

// NotificationDelivery is one event for one destination: a webhook, or one
// browser (push subscription) of a user. Payload is the JSON sent on every
// attempt; PublicID is its X-InfraLens-Delivery.
type NotificationDelivery struct {
	ID             uint64 `gorm:"primaryKey"`
	DeliveryKey    string
	PublicID       string
	EventType      string
	AlertID        *uint
	AlertEventID   *uint64
	Rules          JSONList[RuleRef] `gorm:"type:jsonb"`
	ServerID       *uint
	ServerName     string
	Kind           vo.AlertKind
	Resource       string
	Severity       vo.Severity
	Channel        string
	Target         string // "webhook:<id>" or "push:<subscription id>"
	WebhookID      *uint
	SubscriptionID *uint
	UserID         *uint
	Destination    string
	Payload        []byte `json:"-"`
	Status         string
	Attempts       int
	MaxAttempts    int
	NextAttemptAt  time.Time
	LeaseUntil     *time.Time
	LastStatus     int
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	CompletedAt    *time.Time
}

// NotificationAttempt is one try of a delivery.
type NotificationAttempt struct {
	ID         uint64 `gorm:"primaryKey"`
	DeliveryID uint64
	Number     int
	StartedAt  time.Time
	DurationMS int `gorm:"column:duration_ms"`
	Outcome    string
	Status     int
	Error      string
	Response   string
}
