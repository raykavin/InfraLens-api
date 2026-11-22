package push

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

// ErrTooManyDevices is returned when a user already has the maximum
// number of push devices.
var ErrTooManyDevices = errors.New("too many push devices")

// ErrDisabled is returned when the platform has no Firebase configured:
// push can be neither enabled nor sent.
var ErrDisabled = errors.New("push notifications are not configured")

// WebConfig is the public configuration of the Firebase web app browsers
// obtain their registration tokens with.
type WebConfig struct {
	APIKey, AuthDomain, ProjectID, MessagingSenderID, AppID, VAPIDKey string
}

// Service holds the push use cases.
type Service struct {
	Repo port.PushRepository
	Enc  port.Encryptor
	// Sender and Web are nil without Firebase: push is off.
	Sender port.PushSender
	Web    *WebConfig
	Audit  *audit.Recorder
	Now    func() time.Time
}

// Enabled reports whether push can be used.
func (s *Service) Enabled() bool { return s.Sender != nil && s.Web != nil }

// own returns the user's device; another user's is not found.
func (s *Service) own(ctx context.Context, userID, id uint) (*entity.PushSubscription, error) {
	sub, err := s.Repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if sub.UserID != userID {
		return nil, errs.ErrNotFound
	}
	return sub, nil
}

// open decrypts a stored registration token.
func (s *Service) open(sub *entity.PushSubscription) (string, error) {
	plain, err := s.Enc.Decrypt(sub.Token)
	if err != nil {
		return "", fmt.Errorf("decrypt push token: %w", err)
	}
	defer clear(plain)
	return string(plain), nil
}

// messageData turns a stored notice into the data of a push message: what
// the service worker shows (title, body), the page a click opens (url), the
// buttons (actions, as JSON) and the identifiers an open page uses to show
// the details (extra). All values are strings, as FCM requires.
func messageData(payload []byte, actions []notification.PushAction, extra map[string]string) (map[string]string, error) {
	var n notification.PushNotice
	if err := json.Unmarshal(payload, &n); err != nil {
		return nil, fmt.Errorf("decode push notice: %w", err)
	}
	data := map[string]string{"title": n.Title, "body": n.Body, "url": n.URL, "tag": n.Tag}
	if n.Test {
		data["test"] = "true"
	}
	if len(actions) > 0 {
		b, err := json.Marshal(actions)
		if err != nil {
			return nil, err
		}
		data["actions"] = string(b)
	}
	for k, v := range extra {
		if v != "" {
			data[k] = v
		}
	}
	return data, nil
}

func idText(id *uint) string {
	if id == nil {
		return ""
	}
	return strconv.FormatUint(uint64(*id), 10)
}
