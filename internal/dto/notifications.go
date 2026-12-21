package dto

import (
	"encoding/json"
	"time"

	"github.com/raykavin/gobox/pagination"
)

// WebhookSearchRequest filters and pages webhooks.
type WebhookSearchRequest struct {
	// Query matches name, description and URL.
	Query string          `json:"query" binding:"max=200"`
	Page  pagination.Page `json:"page"`
} // @name WebhookSearchRequest

// WebhookHeader is a custom header sent with every request of a webhook.
type WebhookHeader struct {
	Name string `json:"name"`
	// Value null keeps the stored value (update). Values are never returned.
	Value *string `json:"value"`
} // @name WebhookHeader

// WebhookRequest creates a webhook or replaces its editable fields.
type WebhookRequest struct {
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
	// URL is http or https; private addresses only within
	// notifications.allowed_private_networks. Redirects are never followed.
	URL     string `json:"url" binding:"required"`
	Enabled bool   `json:"enabled"`
	// Secret signs every request (HMAC-SHA256, 16 to 256 printable ASCII
	// characters without spaces). Required on create; null or absent keeps
	// the stored secret on update. Never returned.
	Secret *string `json:"secret"`
	// Headers is the complete list of custom headers (at most 10). Absent
	// keeps every stored header (update); [] removes them all.
	Headers []WebhookHeader `json:"headers"`
	// TimeoutSeconds is the time limit of each attempt (1 to the global limit).
	TimeoutSeconds int `json:"timeout_seconds" binding:"required"`
	// MaxAttempts is the delivery attempts, first one included (1 to the
	// global limit).
	MaxAttempts int `json:"max_attempts" binding:"required"`
} // @name WebhookRequest

// Webhook is a webhook as administrators see it: never the secret or the
// header values.
type Webhook struct {
	ID             uint      `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	URL            string    `json:"url"`
	Enabled        bool      `json:"enabled"`
	HeaderNames    []string  `json:"header_names"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	MaxAttempts    int       `json:"max_attempts"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	UpdatedBy      string    `json:"updated_by"`
} // @name Webhook

// WebhookPolicy is what every webhook stays within now.
type WebhookPolicy struct {
	MaxTimeoutSeconds int `json:"max_timeout_seconds"`
	MaxAttempts       int `json:"max_attempts"`
	MaxHeaders        int `json:"max_headers"`
	// PrivateNetworks are the only non-public networks (CIDR) webhooks may
	// reach (notifications.allowed_private_networks).
	PrivateNetworks []string `json:"private_networks"`
} // @name WebhookPolicy

// SendResult is the outcome of one send attempt. Accepted means the
// destination took the message, not that anyone read it.
type SendResult struct {
	Outcome string `json:"outcome" enums:"accepted,failed,rejected,blocked"`
	// Status is the HTTP status of the response (0 without a response).
	Status     int    `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error"`
	// Response is the start of the response body (printable text, at most
	// 512 characters).
	Response string    `json:"response"`
	SentAt   time.Time `json:"sent_at"`
} // @name SendResult

// WebhookTestResult is the outcome of a test send.
type WebhookTestResult struct {
	SendResult
	// DeliveryID is the X-InfraLens-Delivery header of the request.
	DeliveryID string `json:"delivery_id"`
} // @name WebhookTestResult

// PushSubscribeRequest registers the Firebase Cloud Messaging token of the
// signed-in user's current browser.
type PushSubscribeRequest struct {
	Token string `json:"token" binding:"required,max=4096"`
	// PreviousTokenSHA256 (hex) is the token this browser had before, when
	// Firebase replaced it: that device is removed.
	PreviousTokenSHA256 string `json:"previous_token_sha256" binding:"omitempty,len=64,hexadecimal"`
	Label               string `json:"label" binding:"max=100"`
} // @name PushSubscribeRequest

// PushDevice is one browser where the signed-in user enabled push.
type PushDevice struct {
	ID    uint   `json:"id"`
	Label string `json:"label"`
	// TokenSHA256 (hex) lets a browser recognize its own device without the
	// API returning the token.
	TokenSHA256   string     `json:"token_sha256"`
	CreatedAt     time.Time  `json:"created_at"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	LastFailureAt *time.Time `json:"last_failure_at"`
	LastError     string     `json:"last_error"`
} // @name PushDevice

// PushFirebase is the public configuration of the Firebase web app the
// browser obtains its token with.
type PushFirebase struct {
	APIKey            string `json:"api_key"`
	AuthDomain        string `json:"auth_domain,omitempty"`
	ProjectID         string `json:"project_id"`
	MessagingSenderID string `json:"messaging_sender_id"`
	AppID             string `json:"app_id"`
	VAPIDKey          string `json:"vapid_key"`
} // @name PushFirebase

// PushStatus is the signed-in user's push setup: enabled is false (and
// firebase null) when the platform has no Firebase configured.
type PushStatus struct {
	Enabled  bool          `json:"enabled"`
	Firebase *PushFirebase `json:"firebase"`
	Devices  []PushDevice  `json:"devices"`
} // @name PushStatus

// PushTestResult is the outcome of a test notification.
type PushTestResult struct {
	SendResult
	// Removed means the push service no longer knew the token and the
	// device was deleted.
	Removed bool `json:"removed"`
} // @name PushTestResult

// RuleSearchRequest filters and pages notification rules.
type RuleSearchRequest struct {
	// Query matches name and description.
	Query string          `json:"query" binding:"max=200"`
	Page  pagination.Page `json:"page"`
} // @name NotificationRuleSearchRequest

// RuleRequest creates a notification rule or replaces it. Empty filter
// lists match everything; the Docker filters (compose_projects, services,
// containers) only match container alerts.
type RuleRequest struct {
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	// Kinds are the triggers (alert kinds); empty covers every kind.
	Kinds []string `json:"kinds" binding:"max=20"`
	// MinSeverity is the least severe alert notified. Improvements
	// (lowered, resolved) compare the highest severity the alert reached.
	MinSeverity string `json:"min_severity" binding:"required,oneof=warning critical"`
	// OnOpen, OnChange (escalated or lowered) and OnRecovery choose the
	// transitions notified; at least one. An escalation into the rule's
	// range counts as the opening for a rule without OnChange.
	OnOpen          bool     `json:"on_open"`
	OnChange        bool     `json:"on_change"`
	OnRecovery      bool     `json:"on_recovery"`
	ServerIDs       []uint   `json:"server_ids" binding:"max=100"`
	Tags            []string `json:"tags" binding:"max=100"`
	ComposeProjects []string `json:"compose_projects" binding:"max=100"`
	Services        []string `json:"services" binding:"max=100"`
	Containers      []string `json:"containers" binding:"max=100"`
	// CooldownSeconds is the shortest time between two notified openings of
	// the same condition (server, kind, resource): 0 to 86400.
	CooldownSeconds int `json:"cooldown_seconds"`
	// RepeatSeconds reminds of an alert still open: 0 (never) or 900 to
	// 604800.
	RepeatSeconds int `json:"repeat_seconds"`
	// WebhookIDs and UserIDs are the recipients (N:N); an enabled rule
	// needs at least one. A user receives on every browser where they
	// enabled push, only alerts their profile lets them see.
	WebhookIDs []uint `json:"webhook_ids" binding:"max=100"`
	UserIDs    []uint `json:"user_ids" binding:"max=100"`
} // @name NotificationRuleRequest

// Rule is a notification rule with its recipients.
type Rule struct {
	ID              uint      `json:"id"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	Enabled         bool      `json:"enabled"`
	Kinds           []string  `json:"kinds"`
	MinSeverity     string    `json:"min_severity"`
	OnOpen          bool      `json:"on_open"`
	OnChange        bool      `json:"on_change"`
	OnRecovery      bool      `json:"on_recovery"`
	ServerIDs       []uint    `json:"server_ids"`
	Tags            []string  `json:"tags"`
	ComposeProjects []string  `json:"compose_projects"`
	Services        []string  `json:"services"`
	Containers      []string  `json:"containers"`
	CooldownSeconds int       `json:"cooldown_seconds"`
	RepeatSeconds   int       `json:"repeat_seconds"`
	WebhookIDs      []uint    `json:"webhook_ids"`
	UserIDs         []uint    `json:"user_ids"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	UpdatedBy       string    `json:"updated_by"`
} // @name NotificationRule

// Recipient is an account rules can notify. Alerts and Containers come
// from its profile; a disabled account receives nothing.
type Recipient struct {
	ID    uint   `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	// Alerts means the user may receive host alerts (alerts:read);
	// Containers, container alerts too (containers:read).
	Alerts     bool `json:"alerts"`
	Containers bool `json:"containers"`
	// Devices is how many browsers have push enabled; with 0 the user
	// receives nothing until they enable push in Minha conta.
	Devices int `json:"devices"`
	// Disabled accounts receive nothing.
	Disabled    bool       `json:"disabled"`
	LastLoginAt *time.Time `json:"last_login_at"`
} // @name NotificationRecipient

// DeliverySearchRequest filters and pages the delivery history.
type DeliverySearchRequest struct {
	// Query matches the server, the destination and the rule names.
	Query   string          `json:"query" binding:"max=200"`
	Status  string          `json:"status" binding:"omitempty,oneof=pending processing accepted failed exhausted suppressed"`
	Channel string          `json:"channel" binding:"omitempty,oneof=webhook push"`
	AlertID *uint           `json:"alert_id"`
	Page    pagination.Page `json:"page"`
} // @name DeliverySearchRequest

// RuleRef names a rule that sent a delivery.
type RuleRef struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
} // @name NotificationRuleRef

// Delivery is one notification for one destination. Accepted means the
// destination took it, not that anyone read it; a retry or a lost response
// may deliver it more than once.
type Delivery struct {
	ID uint64 `json:"id"`
	// PublicID is the X-InfraLens-Delivery header, the same on every attempt.
	PublicID  string    `json:"public_id"`
	EventType string    `json:"event_type" enums:"alert.opened,alert.escalated,alert.lowered,alert.resolved,alert.reminder,notifications.suppressed"`
	AlertID   *uint     `json:"alert_id"`
	Rules     []RuleRef `json:"rules"`
	ServerID  *uint     `json:"server_id"`
	// ServerName, Kind, Resource and Severity are as of the event.
	ServerName  string `json:"server_name"`
	Kind        string `json:"kind"`
	Resource    string `json:"resource"`
	Severity    string `json:"severity"`
	Channel     string `json:"channel" enums:"webhook,push"`
	Destination string `json:"destination"`
	WebhookID   *uint  `json:"webhook_id"`
	UserID      *uint  `json:"user_id"`
	// Status: suppressed was not sent (too many for the destination at
	// once); failed is permanent; exhausted ran out of attempts.
	Status      string `json:"status" enums:"pending,processing,accepted,failed,exhausted,suppressed"`
	Attempts    int    `json:"attempts"`
	MaxAttempts int    `json:"max_attempts"`
	// NextAttemptAt is set while pending.
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	LastStatus    int        `json:"last_status"`
	LastError     string     `json:"last_error"`
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at"`
} // @name Delivery

// DeliveryAttempt is one try of a delivery.
type DeliveryAttempt struct {
	Number     int       `json:"number"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int       `json:"duration_ms"`
	Outcome    string    `json:"outcome" enums:"accepted,failed,rejected,blocked"`
	Status     int       `json:"status"`
	Error      string    `json:"error"`
	// Response is the start of the response body (printable text).
	Response string `json:"response"`
} // @name DeliveryAttempt

// DeliveryDetail is a delivery with what every attempt sends and the
// attempts themselves, oldest first. The list is attempt_log so it does
// not hide the attempts count of the delivery.
type DeliveryDetail struct {
	Delivery
	// Payload is the webhook envelope or the generic push notice.
	Payload    json.RawMessage   `json:"payload" swaggertype:"object"`
	AttemptLog []DeliveryAttempt `json:"attempt_log"`
} // @name DeliveryDetail
