package notification

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
)

// Limits of a webhook.
const (
	MaxURLLength   = 2048
	MaxHeaders     = 10
	maxHeaderName  = 64
	MaxHeaderValue = 1024
	MinSecret      = 16
	MaxSecret      = 256
)

// PayloadVersion is the version of the webhook payload contract (MANUAL,
// "Webhook contract"). A breaking change to Envelope bumps it.
const PayloadVersion = 1

// EventTest is the type of test sends.
const EventTest = "test"

// Envelope is the JSON body of every webhook request. ID identifies the
// event; receivers deduplicate on it (or on the delivery header), since a
// retry repeats a request that may already have been processed.
type Envelope struct {
	Version    int       `json:"version"`
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	Test       bool      `json:"test"`
	OccurredAt time.Time `json:"occurred_at"`
	Data       any       `json:"data"`
}

// PushNotice is what the service worker shows. It can appear on a locked
// screen, so it never carries sensitive detail: the app shows that after
// the user opens it and signs in.
type PushNotice struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url,omitempty"` // path in the app, opened on click
	Tag   string `json:"tag,omitempty"` // a newer notice with the same tag replaces the older
	Test  bool   `json:"test,omitempty"`
}

// reservedHeaders are set by the platform or by HTTP itself.
var reservedHeaders = map[string]bool{
	"host": true, "content-type": true, "content-length": true, "content-encoding": true,
	"transfer-encoding": true, "connection": true, "keep-alive": true, "upgrade": true,
	"te": true, "trailer": true, "expect": true, "user-agent": true, "date": true,
}

var reservedPrefixes = []string{"x-infralens-", "sec-", "proxy-"}

var headerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

// ValidateURL checks a webhook URL: http or https, with a host, without
// credentials or fragment, and an IP literal (or localhost) only when the
// policy allows it. Host names are checked again after DNS resolution, at
// each connection.
func ValidateURL(e *errs.ValidationError, field, raw string, p Policy) {
	u, err := url.Parse(raw)
	switch {
	case raw == "":
		e.Add(field, "is required")
	case len(raw) > MaxURLLength:
		e.Add(field, "is too long")
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Opaque != "":
		e.Add(field, "must be an http or https URL")
	case u.User != nil:
		e.Add(field, "must not contain a user or password")
	case strings.Contains(raw, "#"):
		e.Add(field, "must not contain a fragment")
	case !hostAllowed(u.Hostname(), p):
		e.Add(field, "points to a private address outside the allowed networks")
	}
}

func hostAllowed(host string, p Policy) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return p.Allows(netip.AddrFrom4([4]byte{127, 0, 0, 1})) || p.Allows(netip.IPv6Loopback())
	}
	addr, err := netip.ParseAddr(host)
	return err != nil || p.Allows(addr)
}

// ValidateHeaderName checks a custom header name: letters, digits and
// hyphens, and nothing the platform or HTTP itself controls.
func ValidateHeaderName(e *errs.ValidationError, field, name string) {
	lower := strings.ToLower(name)
	switch {
	case name == "":
		e.Add(field, "is required")
	case len(name) > maxHeaderName:
		e.Add(field, "is too long")
	case !headerName.MatchString(name):
		e.Add(field, "is not a valid header name")
	case reservedHeaders[lower] || hasPrefix(lower, reservedPrefixes):
		e.Add(field, "is controlled by the platform")
	}
}

// ValidateHeaderValue checks a custom header value: one line of printable
// ASCII.
func ValidateHeaderValue(e *errs.ValidationError, field, value string) {
	switch {
	case value == "":
		e.Add(field, "is required")
	case len(value) > MaxHeaderValue:
		e.Add(field, "is too long")
	case !ascii(value, ' ', true):
		e.Add(field, "must be one line of printable ASCII text")
	}
}

// ValidateSecret checks a signing secret: printable ASCII without spaces,
// so the receiver can configure exactly the same string.
func ValidateSecret(e *errs.ValidationError, field, secret string) {
	switch {
	case len(secret) < MinSecret:
		e.Add(field, "must have at least 16 characters")
	case len(secret) > MaxSecret:
		e.Add(field, "must have at most 256 characters")
	case !ascii(secret, '!', false):
		e.Add(field, "must be printable ASCII without spaces")
	}
}

// ascii reports whether s holds only bytes from lowest to '~' (and tabs
// when allowed).
func ascii(s string, lowest byte, tab bool) bool {
	for i := range len(s) {
		c := s[i]
		if tab && c == '\t' {
			continue
		}
		if c < lowest || c > '~' {
			return false
		}
	}
	return true
}

func hasPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
