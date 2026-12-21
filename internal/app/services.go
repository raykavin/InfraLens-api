package app

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/egress"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/eventbus"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/fcm"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/sshclient"
	"github.com/raykavin/infra-lens/internal/adapter/outbound/webhook"
	"github.com/raykavin/infra-lens/internal/config"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/infra/crypto"
	"github.com/raykavin/infra-lens/internal/port"
)

// services holds the external integrations: SSH, key handling, the
// at-rest encryptor, the password hasher, the in-process event hub and the
// notification senders.
type services struct {
	ssh  *sshclient.Client
	keys sshclient.KeyManager
	enc  port.Encryptor
	// passwords hashes and checks the accounts' passwords.
	passwords port.PasswordHasher
	hub       *eventbus.Hub
	// policy is where webhooks may connect; push (Firebase) gets no private
	// network at all.
	policy   notification.Policy
	webhooks port.WebhookSender
	// push is nil without Firebase: push is off.
	push port.PushSender
}

func newServices(cfg *config.Config) (*services, error) {
	enc, err := crypto.NewEncryptor(cfg.Security.MasterKey, cfg.Security.MasterKeyFile)
	if err != nil {
		return nil, err
	}
	nets, err := cfg.Notifications.PrivateNetworks()
	if err != nil {
		return nil, err
	}
	policy := notification.Policy{Allowed: nets}
	s := &services{
		ssh: &sshclient.Client{
			ConnectTimeout: cfg.Monitoring.ConnectTimeout,
			CommandTimeout: cfg.Monitoring.CommandTimeout,
		},
		enc:       enc,
		passwords: crypto.DefaultArgon2id,
		hub:       eventbus.New(),
		policy:    policy,
		webhooks: webhook.Sender{
			Client: egress.Client(policy),
			Now:    time.Now,
		},
	}
	if f := cfg.Notifications.Push.Firebase; f.Enabled {
		sender, err := newFirebase(f)
		if err != nil {
			return nil, err
		}
		s.push = sender // assigned only when built: a nil *fcm.Sender would make a non-nil interface
	}
	return s, nil
}

// newFirebase builds the push sender from the service account (inline or
// from its file); a key that doesn't parse stops the API at startup.
func newFirebase(f config.Firebase) (*fcm.Sender, error) {
	creds := []byte(strings.TrimSpace(f.Credentials))
	if f.CredentialsFile != "" {
		b, err := os.ReadFile(f.CredentialsFile)
		if err != nil {
			return nil, fmt.Errorf("firebase credentials file: %w", err)
		}
		creds = b
	}
	sender, err := fcm.New(fcm.Config{
		ProjectID:   strings.TrimSpace(f.ProjectID),
		Credentials: creds,
		HTTPClient:  egress.Client(notification.Policy{}),
	})
	clear(creds)
	if err != nil {
		return nil, fmt.Errorf("notifications.push.firebase: %w", err)
	}
	return sender, nil
}
