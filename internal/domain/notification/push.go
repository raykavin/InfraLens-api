package notification

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

// Limits of push devices.
const (
	// MaxTokenLength bounds an FCM registration token (a few hundred
	// characters in practice).
	MaxTokenLength = 4096
	MaxLabelLength = 100
	// MaxDevices is how many browsers one user may enable.
	MaxDevices = 20
)

// ValidateToken checks the FCM registration token a browser obtained:
// present, bounded and without whitespace.
func ValidateToken(e *errs.ValidationError, field, token string) {
	switch {
	case token == "":
		e.Add(field, "is required")
	case len(token) > MaxTokenLength:
		e.Add(field, "is too long")
	case strings.IndexFunc(token, unicode.IsSpace) >= 0:
		e.Add(field, "is invalid")
	}
}

// PushAction is a button of a push notification and the page of the
// platform it opens.
type PushAction struct {
	Action string `json:"action"`
	Title  string `json:"title"`
	URL    string `json:"url"`
}

// PushActions are the buttons of a delivery's notification: the alert
// itself and its server, when the delivery has them. Identifiers only: the
// pages show the details after signing in.
func PushActions(alertID, serverID *uint) []PushAction {
	var out []PushAction
	if alertID != nil {
		out = append(out, PushAction{
			Action: "alert",
			Title:  "Ver alerta",
			URL:    AlertLink(*alertID),
		})
	}
	if serverID != nil {
		out = append(out, PushAction{
			Action: "server",
			Title:  "Ver servidor",
			URL:    fmt.Sprintf("/servers/%d", *serverID),
		})
	}
	return out
}

// AlertLink is the page of one alert (the alerts page opens its details).
func AlertLink(alertID uint) string { return fmt.Sprintf("/alerts?alerta=%d", alertID) }
