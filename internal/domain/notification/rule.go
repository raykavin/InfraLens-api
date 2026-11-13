package notification

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Notification types: the webhook envelope's type and X-InfraLens-Event.
const (
	EventAlertOpened    = "alert.opened"
	EventAlertEscalated = "alert.escalated"
	EventAlertLowered   = "alert.lowered"
	EventAlertResolved  = "alert.resolved"
	EventAlertReminder  = "alert.reminder"
	// EventSuppressed tells a destination that further events of the
	// current window were held back (storm guard).
	EventSuppressed = "notifications.suppressed"
)

// Storm guard: a destination gets at most StormLimit alert notifications
// per StormWindow; the rest are recorded as suppressed and replaced by one
// EventSuppressed notice.
const (
	StormLimit  = 20
	StormWindow = 10 * time.Minute
)

// KnownKinds are the alert kinds rules may trigger on, in display order.
var KnownKinds = []vo.AlertKind{
	vo.AlertUnavailable, vo.AlertCollectionFailure, vo.AlertCPU, vo.AlertMemory, vo.AlertSwap, vo.AlertDisk,
	vo.AlertInodes, vo.AlertContainerStopped, vo.AlertContainerUnhealthy, vo.AlertContainerRestarts,
	vo.AlertContainerCPU, vo.AlertContainerMemory, vo.AlertDockerCollection,
}

// EventType maps an alert event to its notification type. ok is false
// for transitions nobody is notified about: an alert closed because its
// monitoring stopped (server archived, Docker turned off) is no recovery.
func EventType(event, resolution string) (string, bool) {
	switch event {
	case entity.AlertEventOpened:
		return EventAlertOpened, true
	case entity.AlertEventEscalated:
		return EventAlertEscalated, true
	case entity.AlertEventLowered:
		return EventAlertLowered, true
	case entity.AlertEventResolved:
		return EventAlertResolved, resolution == entity.ResolutionRecovered
	}
	return "", false
}

// ContainerRef identifies the container of a Docker alert.
type ContainerRef struct {
	Project string `json:"project,omitempty"`
	Service string `json:"service,omitempty"`
	Name    string `json:"name,omitempty"`
}

// ContainerOf reads the identity a container alert keeps in its resource
// ("compose:<project>/<service>/<replica>" or "name:<container>"). The
// name of a Compose container comes from the inventory (name).
func ContainerOf(resource, name string) ContainerRef {
	if rest, ok := strings.CutPrefix(resource, "compose:"); ok {
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) >= 2 {
			return ContainerRef{
				Project: parts[0],
				Service: parts[1],
				Name:    name,
			}
		}
	}
	if n, ok := strings.CutPrefix(resource, "name:"); ok {
		return ContainerRef{Name: n}
	}
	return ContainerRef{}
}

// Trigger is an alert transition as rules see it.
type Trigger struct {
	Type      string // Event*
	Kind      vo.AlertKind
	Severity  vo.Severity // after the transition
	Previous  vo.Severity // before the transition (escalated, lowered)
	Peak      vo.Severity // the highest severity the alert reached
	ServerID  uint
	Tags      []string
	Container ContainerRef // container alerts only
}

// compared is the severity filters look at: the new severity of a
// problem, and for an improvement (lowered, resolved) the highest one the
// alert reached, so the good news reaches whoever got the bad news.
func (t Trigger) compared() vo.Severity {
	if t.Type == EventAlertLowered || t.Type == EventAlertResolved {
		return t.Peak
	}
	return t.Severity
}

// AtLeast reports whether s is min or more severe.
func AtLeast(s, min vo.Severity) bool { return rank(s) >= rank(min) }

func rank(s vo.Severity) int {
	switch s {
	case vo.SeverityCritical:
		return 2
	case vo.SeverityWarning:
		return 1
	}
	return 0
}

// Opens reports whether t brings the alert into the rule's range: an
// opening, or an escalation from below the rule's minimum severity (for a
// "critical only" rule, the alert becoming critical). The rule's cooldown
// applies to these.
func Opens(r entity.NotificationRule, t Trigger) bool {
	return t.Type == EventAlertOpened || (t.Type == EventAlertEscalated && !AtLeast(t.Previous, r.MinSeverity))
}

// Matches reports whether the rule notifies t. The history checks
// (cooldown, a recovery only going where the problem went) belong to the
// dispatcher, which knows the deliveries.
func Matches(r entity.NotificationRule, t Trigger) bool {
	if !r.Enabled {
		return false
	}
	switch t.Type {
	case EventAlertOpened:
		if !r.OnOpen {
			return false
		}
	case EventAlertEscalated:
		// An escalation into the rule's range is, for the rule, the opening:
		// "critical only" hears of an alert that opened as a warning.
		if !r.OnChange && (!r.OnOpen || AtLeast(t.Previous, r.MinSeverity)) {
			return false
		}
	case EventAlertLowered:
		if !r.OnChange {
			return false
		}
	case EventAlertResolved:
		if !r.OnRecovery {
			return false
		}
	case EventAlertReminder:
		if r.RepeatSeconds == 0 {
			return false
		}
	default:
		return false
	}
	if len(r.Kinds) > 0 && !slices.Contains(r.Kinds, t.Kind) {
		return false
	}
	if len(r.ServerIDs) > 0 && !slices.Contains(r.ServerIDs, t.ServerID) {
		return false
	}
	if len(r.Tags) > 0 && !slices.ContainsFunc(r.Tags, func(tag string) bool { return slices.Contains(t.Tags, tag) }) {
		return false
	}
	if !within(r.ComposeProjects, t.Container.Project) || !within(r.Services, t.Container.Service) ||
		!within(r.Containers, t.Container.Name) {
		return false
	}
	return AtLeast(t.compared(), r.MinSeverity)
}

func within(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }

// Preference keys a user sets in Minha conta (JSON strings).
const (
	PrefPushMinSeverity = "notifications.push.min_severity" // "warning" (default) or "critical"
	PrefPushRecoveries  = "notifications.push.recoveries"   // "on" (default) or "off"
)

// PushPreferences are what a user chose for their push notifications.
type PushPreferences struct {
	MinSeverity vo.Severity
	Recoveries  bool
}

// DefaultPushPreferences applies to users who chose nothing.
var DefaultPushPreferences = PushPreferences{
	MinSeverity: vo.SeverityWarning,
	Recoveries:  true,
}

// Wants reports whether the user wants a push notification of t.
func (p PushPreferences) Wants(t Trigger) bool {
	if t.Type == EventAlertResolved && !p.Recoveries {
		return false
	}
	return AtLeast(t.compared(), p.MinSeverity)
}

// AlertData is the data of an alert notification (webhook payload v1).
// CorrelationID is the same for the opening, the severity changes, the
// reminders and the recovery of one alert.
type AlertData struct {
	CorrelationID string           `json:"correlation_id"`
	Alert         AlertInfo        `json:"alert"`
	Server        ServerInfo       `json:"server"`
	Container     *ContainerRef    `json:"container,omitempty"`
	Rules         []entity.RuleRef `json:"rules"`
}

// AlertInfo is the alert in AlertData.
type AlertInfo struct {
	ID               uint         `json:"id"`
	Kind             vo.AlertKind `json:"kind"`
	Resource         string       `json:"resource"`
	Severity         vo.Severity  `json:"severity"`
	PreviousSeverity vo.Severity  `json:"previous_severity,omitempty"`
	Status           string       `json:"status"`
	Value            float64      `json:"value"`
	Threshold        float64      `json:"threshold"`
	Message          string       `json:"message"`
	OpenedAt         time.Time    `json:"opened_at"`
	ResolvedAt       *time.Time   `json:"resolved_at"`
}

// ServerInfo is the server in AlertData.
type ServerInfo struct {
	ID   uint     `json:"id"`
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// SuppressedData is the data of EventSuppressed.
type SuppressedData struct {
	Message     string    `json:"message"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Limit       int       `json:"limit"`
}

// CorrelationID names an alert across its notifications.
func CorrelationID(alertID uint) string { return fmt.Sprintf("alert-%d", alertID) }

// AlertNotice is the push notice of an alert notification. It is generic
// on purpose (no server, metric or resource): it may show on a locked
// screen; the details are in the platform after signing in.
func AlertNotice(eventType string, severity vo.Severity, alertID uint) PushNotice {
	title := "infra-lens · alerta de atenção"
	switch {
	case eventType == EventAlertResolved:
		title = "infra-lens · alerta resolvido"
	case eventType == EventAlertLowered:
		title = "infra-lens · alerta amenizado"
	case eventType == EventAlertReminder:
		title = "infra-lens · alerta ainda aberto"
	case severity == vo.SeverityCritical:
		title = "infra-lens · alerta crítico"
	}
	return PushNotice{
		Title: title,
		Body:  "Abra a plataforma para ver os detalhes.",
		URL:   AlertLink(alertID),
		Tag:   CorrelationID(alertID),
	}
}

// SuppressedNotice is the push notice of EventSuppressed.
var SuppressedNotice = PushNotice{
	Title: "infra-lens · muitos alertas",
	Body:  "Vários alertas em sequência. Abra a plataforma para ver o estado atual.",
	URL:   "/alerts",
	Tag:   "infra-lens-storm",
}

// Retry timing: the n-th retry waits RetryFloor plus a random time up to
// min(RetryCap, RetryBase·2ⁿ⁻¹) (full jitter), or what the destination
// asked for (Retry-After) when longer, up to RetryAfterCap.
const (
	RetryFloor    = 5 * time.Second
	RetryBase     = 30 * time.Second
	RetryCap      = 30 * time.Minute
	RetryAfterCap = time.Hour
)

// Backoff is the wait before the retry that follows attempt n (n >= 1).
func Backoff(n int, retryAfter time.Duration) time.Duration {
	ceiling := RetryCap
	if n >= 1 && n < 16 {
		ceiling = min(RetryCap, RetryBase<<(n-1))
	}
	d := RetryFloor + rand.N(ceiling) // #nosec G404 -- jitter, not a secret
	return max(d, min(retryAfter, RetryAfterCap))
}
