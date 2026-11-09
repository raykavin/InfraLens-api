package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
)

// ErrBlocked is returned when the policy refuses the dialed address.
var ErrBlocked = errors.New("destination address not allowed")

const (
	maxRead       = 64 << 10 // response bytes read before closing
	excerptLen    = 512      // response bytes kept
	maxRetryAfter = time.Hour
)

// Client returns an HTTP client that enforces the policy. Each request is
// bounded by its context deadline.
func Client(p notification.Policy) *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !p.Allows(ap.Addr()) {
				return ErrBlocked
			}
			return nil
		},
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil, // a proxy would make the dialed address the proxy's
			DialContext:            dialer.DialContext,
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    10 * time.Second,
			MaxIdleConns:           32,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Result classifies the response of one attempt, or the error that
// prevented it, and closes the body. The error text never includes the
// URL: net/http errors do, and a URL may carry credentials.
func Result(resp *http.Response, err error, took time.Duration) port.SendResult {
	r := port.SendResult{Duration: took}
	if err != nil {
		r.Outcome, r.Error = describe(err)
		return r
	}
	defer func() { _ = resp.Body.Close() }() // read-only; nothing to recover
	// A failed read only shortens the excerpt.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
	s := resp.StatusCode
	r.Status, r.Response = s, Excerpt(body)
	switch {
	case s >= 200 && s < 300:
		r.Outcome = port.SendAccepted
		return r
	case s >= 300 && s < 400:
		r.Outcome, r.Error = port.SendRejected, "HTTP "+strconv.Itoa(s)+": redirect not followed"
		return r
	case s == http.StatusRequestTimeout || s == http.StatusTooManyRequests || s >= 500:
		r.Outcome, r.RetryAfter = port.SendFailed, retryAfter(resp.Header.Get("Retry-After"))
	default:
		r.Outcome, r.Gone = port.SendRejected, s == http.StatusNotFound || s == http.StatusGone
	}
	r.Error = "HTTP " + strconv.Itoa(s)
	return r
}

func describe(err error) (port.SendOutcome, string) {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.Is(err, ErrBlocked):
		return port.SendBlocked, "destination address not allowed by the network policy"
	case errors.Is(err, context.Canceled):
		return port.SendFailed, "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return port.SendFailed, "timed out"
	case errors.As(err, &dnsErr):
		return port.SendFailed, "host name not resolved"
	case errors.As(err, &certErr):
		return port.SendFailed, "TLS certificate not trusted"
	case errors.Is(err, syscall.ECONNREFUSED):
		return port.SendFailed, "connection refused"
	default:
		return port.SendFailed, "connection failed"
	}
}

// retryAfter reads Retry-After in seconds or as an HTTP date, capped.
func retryAfter(v string) time.Duration {
	var d time.Duration
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = time.Until(t)
	}
	return min(max(d, 0), maxRetryAfter)
}

// Excerpt returns the start of a response body as printable text.
func Excerpt(b []byte) string {
	if len(b) > excerptLen {
		b = b[:excerptLen]
	}
	s := strings.ToValidUTF8(string(b), "") // also drops a rune cut in half
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s))
}
