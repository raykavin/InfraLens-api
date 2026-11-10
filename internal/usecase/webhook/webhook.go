package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// Service holds the webhook use cases.
type Service struct {
	Repo     port.WebhookRepository
	Enc      port.Encryptor
	Sender   port.WebhookSender
	Settings port.Settings
	// Policy lists the private networks webhooks may reach.
	Policy notification.Policy
	Audit  *audit.Recorder
	Now    func() time.Time
}

// Input is what an administrator sets on a webhook. On update, a nil
// Secret keeps the stored secret, nil Headers keeps every stored header,
// and a header with a nil Value keeps its stored value.
type Input struct {
	Name           string
	Description    string
	URL            string
	Enabled        bool
	Secret         *string
	Headers        []Header
	TimeoutSeconds int
	MaxAttempts    int
}

// Header is one custom header of Input.
type Header struct {
	Name  string
	Value *string
}

// View is a webhook as administrators see it: the names of its custom
// headers, never their values or the secret.
type View struct {
	Webhook     entity.Webhook
	HeaderNames []string
}

// Limits is what every webhook stays within now.
type Limits struct {
	MaxTimeoutSeconds int
	MaxAttempts       int
	// PrivateNetworks are the only non-public networks webhooks may reach.
	PrivateNetworks []netip.Prefix
}

// Limits returns the current limits (Configurações gerais and config.yml).
func (s *Service) Limits() Limits {
	n := s.Settings.Current().Notifications
	return Limits{
		MaxTimeoutSeconds: int(n.WebhookMaxTimeout / time.Second),
		MaxAttempts:       n.MaxAttempts,
		PrivateNetworks:   slices.Clone(s.Policy.Allowed),
	}
}

// check validates in and returns the headers the webhook will have
// (stored values kept where in leaves them out).
func (s *Service) check(in Input, stored map[string]string, creating bool) (map[string]string, error) {
	v := &errs.ValidationError{}
	text(v, "name", in.Name, true, 100)
	text(v, "description", in.Description, false, 500)
	notification.ValidateURL(v, "url", strings.TrimSpace(in.URL), s.Policy)
	switch {
	case in.Secret != nil:
		notification.ValidateSecret(v, "secret", *in.Secret)
	case creating:
		v.Add("secret", "is required")
	}
	lim := s.Limits()
	if in.TimeoutSeconds < 1 || in.TimeoutSeconds > lim.MaxTimeoutSeconds {
		v.Add("timeout_seconds", fmt.Sprintf("must be between 1 and %d", lim.MaxTimeoutSeconds))
	}
	if in.MaxAttempts < 1 || in.MaxAttempts > lim.MaxAttempts {
		v.Add("max_attempts", fmt.Sprintf("must be between 1 and %d", lim.MaxAttempts))
	}
	headers := stored
	if in.Headers != nil {
		headers = make(map[string]string, len(in.Headers))
		if len(in.Headers) > notification.MaxHeaders {
			v.Add("headers", fmt.Sprintf("must have at most %d items", notification.MaxHeaders))
		}
		for i, h := range in.Headers {
			field := fmt.Sprintf("headers[%d]", i)
			name := strings.TrimSpace(h.Name)
			before := len(v.Fields)
			notification.ValidateHeaderName(v, field+".name", name)
			key := textproto.CanonicalMIMEHeaderKey(name)
			if _, dup := headers[key]; dup && len(v.Fields) == before {
				v.Add(field+".name", "is repeated")
			}
			switch old, ok := stored[key]; {
			case h.Value != nil:
				notification.ValidateHeaderValue(v, field+".value", *h.Value)
				headers[key] = *h.Value
			case ok:
				headers[key] = old
			default:
				v.Add(field+".value", "is required")
				headers[key] = ""
			}
		}
	}
	return headers, v.OrNil()
}

func text(v *errs.ValidationError, field, value string, required bool, max int) {
	value = strings.TrimSpace(value)
	switch {
	case required && value == "":
		v.Add(field, "is required")
	case utf8.RuneCountInString(value) > max:
		v.Add(field, "is too long")
	}
}

// sealHeaders encrypts the custom headers.
func (s *Service) sealHeaders(h map[string]string) ([]byte, error) {
	if h == nil {
		h = map[string]string{}
	}
	plain, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return s.Enc.Encrypt(plain)
}

// headers decrypts a webhook's custom headers.
func (s *Service) headers(w *entity.Webhook) (map[string]string, error) {
	plain, err := s.Enc.Decrypt(w.Headers)
	if err != nil {
		return nil, fmt.Errorf("decrypt webhook headers: %w", err)
	}
	defer clear(plain)
	var h map[string]string
	if err := json.Unmarshal(plain, &h); err != nil {
		return nil, fmt.Errorf("decode webhook headers: %w", err)
	}
	return h, nil
}

func (s *Service) view(w *entity.Webhook) (View, error) {
	h, err := s.headers(w)
	if err != nil {
		return View{}, err
	}
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	slices.Sort(names)
	return View{
		Webhook:     *w,
		HeaderNames: names,
	}, nil
}

// host names the destination in the audit trail; the rest of the URL may
// carry a token.
func host(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return ""
}

func actor(ctx context.Context) string {
	if a, ok := userctx.ActorFrom(ctx); ok {
		return a.Name
	}
	return ""
}
