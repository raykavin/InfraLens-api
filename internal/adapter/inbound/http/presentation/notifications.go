package presentation

import (
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/delivery"
	"github.com/raykavin/infra-lens/internal/usecase/push"
	"github.com/raykavin/infra-lens/internal/usecase/rule"
	"github.com/raykavin/infra-lens/internal/usecase/webhook"
)

// Webhook maps a webhook; its secret and header values never leave the API.
func Webhook(v webhook.View) dto.Webhook {
	w := v.Webhook
	return dto.Webhook{
		ID:             w.ID,
		Name:           w.Name,
		Description:    w.Description,
		URL:            w.URL,
		Enabled:        w.Enabled,
		HeaderNames:    v.HeaderNames,
		TimeoutSeconds: w.TimeoutSeconds,
		MaxAttempts:    w.MaxAttempts,
		CreatedAt:      w.CreatedAt,
		UpdatedAt:      w.UpdatedAt,
		UpdatedBy:      w.UpdatedBy,
	}
}

// WebhookPolicy maps the limits every webhook stays within.
func WebhookPolicy(l webhook.Limits) dto.WebhookPolicy {
	nets := make([]string, len(l.PrivateNetworks))
	for i, p := range l.PrivateNetworks {
		nets[i] = p.String()
	}
	return dto.WebhookPolicy{
		MaxTimeoutSeconds: l.MaxTimeoutSeconds,
		MaxAttempts:       l.MaxAttempts,
		MaxHeaders:        notification.MaxHeaders,
		PrivateNetworks:   nets,
	}
}

func sendResult(r port.SendResult, at time.Time) dto.SendResult {
	return dto.SendResult{
		Outcome:    string(r.Outcome),
		Status:     r.Status,
		DurationMS: r.Duration.Milliseconds(),
		Error:      r.Error,
		Response:   r.Response,
		SentAt:     at,
	}
}

// WebhookTestResult maps the outcome of a test send.
func WebhookTestResult(r webhook.TestResult) dto.WebhookTestResult {
	return dto.WebhookTestResult{
		SendResult: sendResult(r.SendResult, r.SentAt),
		DeliveryID: r.DeliveryID,
	}
}

// PushDevice maps a push device; its token never leaves the API.
func PushDevice(s entity.PushSubscription) dto.PushDevice {
	return dto.PushDevice{
		ID:            s.ID,
		Label:         s.Label,
		TokenSHA256:   hex.EncodeToString(s.TokenHash),
		CreatedAt:     s.CreatedAt,
		LastSuccessAt: s.LastSuccessAt,
		LastFailureAt: s.LastFailureAt,
		LastError:     s.LastError,
	}
}

// PushStatus maps the push setup of the signed-in user.
func PushStatus(st push.Status) dto.PushStatus {
	out := dto.PushStatus{
		Enabled: st.Web != nil,
		Devices: Map(st.Devices, PushDevice),
	}
	if w := st.Web; w != nil {
		out.Firebase = &dto.PushFirebase{
			APIKey:            w.APIKey,
			AuthDomain:        w.AuthDomain,
			ProjectID:         w.ProjectID,
			MessagingSenderID: w.MessagingSenderID,
			AppID:             w.AppID,
			VAPIDKey:          w.VAPIDKey,
		}
	}
	return out
}

// PushTestResult maps the outcome of a test notification.
func PushTestResult(r push.TestResult) dto.PushTestResult {
	return dto.PushTestResult{
		SendResult: sendResult(r.SendResult, r.SentAt),
		Removed:    r.Removed,
	}
}

// Rule maps a notification rule with its recipients.
func Rule(r entity.NotificationRule) dto.Rule {
	kinds := make([]string, len(r.Kinds))
	for i, k := range r.Kinds {
		kinds[i] = string(k)
	}
	return dto.Rule{
		ID:              r.ID,
		Name:            r.Name,
		Description:     r.Description,
		Enabled:         r.Enabled,
		Kinds:           kinds,
		MinSeverity:     string(r.MinSeverity),
		OnOpen:          r.OnOpen,
		OnChange:        r.OnChange,
		OnRecovery:      r.OnRecovery,
		ServerIDs:       nonNil(r.ServerIDs),
		Tags:            nonNil(r.Tags),
		ComposeProjects: nonNil(r.ComposeProjects),
		Services:        nonNil(r.Services),
		Containers:      nonNil(r.Containers),
		CooldownSeconds: r.CooldownSeconds,
		RepeatSeconds:   r.RepeatSeconds,
		WebhookIDs:      nonNil(r.WebhookIDs),
		UserIDs:         nonNil(r.UserIDs),
		CreatedAt:       r.CreatedAt,
		UpdatedAt:       r.UpdatedAt,
		UpdatedBy:       r.UpdatedBy,
	}
}

// Recipient maps a user rules can notify.
func Recipient(r rule.Recipient) dto.Recipient {
	return dto.Recipient{
		ID:          r.User.ID,
		Name:        r.User.DisplayName(),
		Email:       r.User.Email,
		Alerts:      r.Alerts,
		Containers:  r.Containers,
		Devices:     r.Devices,
		Disabled:    r.User.Disabled(),
		LastLoginAt: r.User.LastLoginAt,
	}
}

// Delivery maps a delivery without its payload.
func Delivery(d entity.NotificationDelivery) dto.Delivery {
	rules := make([]dto.RuleRef, len(d.Rules))
	for i, r := range d.Rules {
		rules[i] = dto.RuleRef{
			ID:   r.ID,
			Name: r.Name,
		}
	}
	out := dto.Delivery{
		ID:          d.ID,
		PublicID:    d.PublicID,
		EventType:   d.EventType,
		AlertID:     d.AlertID,
		Rules:       rules,
		ServerID:    d.ServerID,
		ServerName:  d.ServerName,
		Kind:        string(d.Kind),
		Resource:    d.Resource,
		Severity:    string(d.Severity),
		Channel:     d.Channel,
		Destination: d.Destination,
		WebhookID:   d.WebhookID,
		UserID:      d.UserID,
		Status:      d.Status,
		Attempts:    d.Attempts,
		MaxAttempts: d.MaxAttempts,
		LastStatus:  d.LastStatus,
		LastError:   d.LastError,
		CreatedAt:   d.CreatedAt,
		CompletedAt: d.CompletedAt,
	}
	if d.Status == entity.DeliveryPending {
		next := d.NextAttemptAt
		out.NextAttemptAt = &next
	}
	return out
}

// DeliveryDetail maps a delivery with its payload and attempts.
func DeliveryDetail(d delivery.Detail) dto.DeliveryDetail {
	return dto.DeliveryDetail{
		Delivery: Delivery(d.Delivery),
		Payload:  json.RawMessage(d.Delivery.Payload),
		AttemptLog: Map(d.Attempts, func(a entity.NotificationAttempt) dto.DeliveryAttempt {
			return dto.DeliveryAttempt{
				Number:     a.Number,
				StartedAt:  a.StartedAt,
				DurationMS: a.DurationMS,
				Outcome:    a.Outcome,
				Status:     a.Status,
				Error:      a.Error,
				Response:   a.Response,
			}
		}),
	}
}

// nonNil keeps empty lists as [] in JSON.
func nonNil[T any, L ~[]T](l L) []T {
	if l == nil {
		return []T{}
	}
	return l
}
