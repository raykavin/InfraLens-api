package fcm

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/egress"
	"github.com/raykavin/infra-lens/internal/port"
)

const (
	defaultEndpoint = "https://fcm.googleapis.com"
	defaultTokenURL = "https://oauth2.googleapis.com/token"
	scope           = "https://www.googleapis.com/auth/firebase.messaging"
	maxRead         = 64 << 10
	// FCM accepts 4 KB of data per message; the notices are far below it.
	maxText = 1024
)

// ErrProjectMismatch is returned when the configured project is not the
// service account's.
var ErrProjectMismatch = errors.New("the Firebase project_id differs from the service account's")

// Config configures a Sender.
type Config struct {
	// ProjectID defaults to the service account's.
	ProjectID string
	// Credentials is the service account JSON key.
	Credentials []byte
	// HTTPClient carries the token requests and the sends (the platform's
	// egress client: public addresses only, no redirects).
	HTTPClient *http.Client
	// Endpoint and TokenURL are for tests.
	Endpoint string
	TokenURL string
}

// Sender implements port.PushSender.
type Sender struct {
	client  *http.Client
	sendURL string
}

var _ port.PushSender = (*Sender)(nil)

type serviceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// New checks the service account and builds the sender. It makes no
// network call: a credential Google refuses shows on the first send.
func New(cfg Config) (*Sender, error) {
	var acct serviceAccount
	if err := json.Unmarshal(cfg.Credentials, &acct); err != nil {
		return nil, errors.New("firebase credentials: not a JSON service account key")
	}
	if acct.Type != "service_account" || acct.ClientEmail == "" || acct.PrivateKey == "" {
		return nil, errors.New("firebase credentials: a service account key (type, client_email, private_key) is required")
	}
	if err := checkKey(acct.PrivateKey); err != nil {
		return nil, err
	}
	project := cfg.ProjectID
	switch {
	case project == "":
		project = acct.ProjectID
	case acct.ProjectID != "" && acct.ProjectID != project:
		return nil, ErrProjectMismatch
	}
	if project == "" {
		return nil, errors.New("firebase credentials: no project_id")
	}
	tokenURL := cfg.TokenURL
	if tokenURL == "" {
		tokenURL = acct.TokenURI
	}
	if tokenURL == "" {
		tokenURL = defaultTokenURL
	}
	endpoint := strings.TrimRight(cfg.Endpoint, "/")
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	base := cfg.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: 15 * time.Second}
	}
	conf := &jwt.Config{
		Email:        acct.ClientEmail,
		PrivateKey:   []byte(acct.PrivateKey),
		PrivateKeyID: acct.PrivateKeyID,
		Scopes:       []string{scope},
		TokenURL:     tokenURL,
	}
	// The access token is cached and renewed before it expires.
	source := oauth2.ReuseTokenSource(nil, conf.TokenSource(context.WithValue(context.Background(), oauth2.HTTPClient, base)))
	client := &http.Client{
		Transport: &oauth2.Transport{
			Source: source,
			Base:   base.Transport,
		},
		Timeout:       base.Timeout,
		CheckRedirect: base.CheckRedirect,
	}
	return &Sender{
		client:  client,
		sendURL: endpoint + "/v1/projects/" + project + "/messages:send",
	}, nil
}

// checkKey verifies the PEM private key is RSA (PKCS#8 or PKCS#1).
func checkKey(key string) error {
	block, _ := pem.Decode([]byte(key))
	if block == nil {
		return errors.New("firebase credentials: private_key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if _, ok := k.(*rsa.PrivateKey); ok {
			return nil
		}
		return errors.New("firebase credentials: private_key is not RSA")
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		return errors.New("firebase credentials: private_key is not a valid RSA key")
	}
	return nil
}

type message struct {
	Message struct {
		Token   string            `json:"token"`
		Data    map[string]string `json:"data"`
		WebPush struct {
			Headers map[string]string `json:"headers"`
		} `json:"webpush"`
	} `json:"message"`
}

// Send posts one data message to a registration token. There is no
// notification block on purpose: the browser's service worker decides how
// to show it (a toast in an open page, a system notification otherwise).
func (s *Sender) Send(ctx context.Context, token string, msg port.PushMessage) port.SendResult {
	start := time.Now()
	if token == "" {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "empty token",
			Gone:    true,
		}
	}
	var m message
	m.Message.Token = token
	m.Message.Data = make(map[string]string, len(msg.Data))
	for k, v := range msg.Data {
		m.Message.Data[k] = truncate(v, maxText)
	}
	h := map[string]string{"TTL": strconv.Itoa(int(msg.TTL / time.Second))}
	if msg.Urgency != "" {
		h["Urgency"] = msg.Urgency
	}
	if msg.Topic != "" {
		h["Topic"] = msg.Topic
	}
	m.Message.WebPush.Headers = h
	body, err := json.Marshal(m)
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "message not encodable",
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.sendURL, bytes.NewReader(body))
	if err != nil {
		return port.SendResult{
			Outcome: port.SendRejected,
			Error:   "request not buildable",
		}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := s.client.Do(req)
	took := time.Since(start)
	if err != nil {
		var auth *oauth2.RetrieveError
		if errors.As(err, &auth) {
			status := 0
			if auth.Response != nil {
				status = auth.Response.StatusCode
			}
			return port.SendResult{
				Outcome:  port.SendFailed,
				Duration: took,
				Error:    fmt.Sprintf("Firebase refused the service account (HTTP %d)", status),
			}
		}
		return egress.Result(nil, err, took) // never the URL nor the token
	}
	defer func() { _ = resp.Body.Close() }() // read-only
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
	return classify(resp, raw, took)
}

// classify maps an FCM answer: a token FCM doesn't know (UNREGISTERED,
// SENDER_ID_MISMATCH, 404, an invalid registration token) is Gone; another
// invalid request is rejected; the rest (quota, unavailable, internal,
// authentication) is retried, after Retry-After when given. Only FCM's
// error code is kept: its messages may quote the request.
func classify(resp *http.Response, raw []byte, took time.Duration) port.SendResult {
	r := port.SendResult{
		Status:   resp.StatusCode,
		Duration: took,
	}
	if resp.StatusCode == http.StatusOK {
		r.Outcome = port.SendAccepted
		return r
	}
	var e struct {
		Error struct {
			Message string `json:"message"`
			Status  string `json:"status"`
			Details []struct {
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e) // an unreadable body leaves the HTTP status
	code := e.Error.Status
	for _, d := range e.Error.Details {
		if d.ErrorCode != "" {
			code = d.ErrorCode
		}
	}
	if code == "" {
		code = "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	r.Response, r.Error = code, "FCM "+code
	invalidToken := strings.Contains(strings.ToLower(e.Error.Message), "registration token")
	switch {
	case code == "UNREGISTERED" || code == "SENDER_ID_MISMATCH" || resp.StatusCode == http.StatusNotFound:
		r.Outcome, r.Gone = port.SendRejected, true
	case (code == "INVALID_ARGUMENT" || resp.StatusCode == http.StatusBadRequest) && invalidToken:
		r.Outcome, r.Gone = port.SendRejected, true
	case code == "INVALID_ARGUMENT" || resp.StatusCode == http.StatusBadRequest:
		r.Outcome = port.SendRejected
	default:
		r.Outcome, r.RetryAfter = port.SendFailed, retryAfter(resp.Header.Get("Retry-After"))
	}
	return r
}

func retryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
		return min(time.Duration(n)*time.Second, time.Hour)
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(time.Until(t), 0), time.Hour)
	}
	return 0
}

// truncate cuts s to at most n bytes, dropping a rune cut in half.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
