package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/egress"
	"github.com/raykavin/infra-lens/internal/port"
)

// Headers the platform sets on every request. They are written after the
// webhook's own headers, which can't name them anyway (see
// notification.ValidateHeaders).
const (
	HeaderEvent     = "X-InfraLens-Event"
	HeaderDelivery  = "X-InfraLens-Delivery"
	HeaderTimestamp = "X-InfraLens-Timestamp"
	HeaderSignature = "X-InfraLens-Signature"
	userAgent       = "infra-lens-webhook/1"
)

// Sign returns the signature header value: "v1=" and the hex HMAC-SHA256
// of "<timestamp>.<delivery id>.<body>" keyed with the webhook's secret.
func Sign(secret []byte, timestamp int64, deliveryID string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strconv.FormatInt(timestamp, 10) + "." + deliveryID + "."))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Sender implements port.WebhookSender.
type Sender struct {
	Client *http.Client // egress client with the network policy
	Now    func() time.Time
}

var _ port.WebhookSender = Sender{}

// Send makes one attempt. Retries are the caller's, with the same delivery
// identifier, so the receiver can discard duplicates.
func (s Sender) Send(ctx context.Context, r port.WebhookRequest) port.SendResult {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(r.Body))
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "invalid URL",
		}
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	ts := s.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set(HeaderEvent, r.Event)
	req.Header.Set(HeaderDelivery, r.DeliveryID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, Sign(r.Secret, ts, r.DeliveryID, r.Body))
	start := time.Now()
	resp, err := s.Client.Do(req)
	return egress.Result(resp, err, time.Since(start))
}
