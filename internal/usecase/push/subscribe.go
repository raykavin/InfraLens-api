package push

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/notification"
)

// SubscribeInput is the registration token Firebase gave the user's
// browser, plus a label the user recognizes the device by.
type SubscribeInput struct {
	Token string
	// PreviousTokenSHA256 is the hex SHA-256 of the token this browser had
	// before, when Firebase replaced it: that device goes.
	PreviousTokenSHA256 string
	Label               string
}

// Subscribe stores the token of the user's current browser, after the
// user granted the browser's permission. Subscribing again from the same
// browser replaces its label; a browser last used by someone else becomes
// this user's.
func (s *Service) Subscribe(ctx context.Context, userID uint, in SubscribeInput) (*entity.PushSubscription, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	v := &errs.ValidationError{}
	notification.ValidateToken(v, "token", in.Token)
	label := strings.TrimSpace(in.Label)
	if utf8.RuneCountInString(label) > notification.MaxLabelLength {
		v.Add("label", "is too long")
	}
	var previous []byte
	if in.PreviousTokenSHA256 != "" {
		b, err := hex.DecodeString(in.PreviousTokenSHA256)
		if err != nil || len(b) != sha256.Size {
			v.Add("previous_token_sha256", "is invalid")
		}
		previous = b
	}
	if err := v.OrNil(); err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(in.Token))
	mine, err := s.Repo.ListByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	has := func(h []byte) bool {
		return slices.ContainsFunc(mine, func(d entity.PushSubscription) bool { return bytes.Equal(d.TokenHash, h) })
	}
	replacing := previous != nil && !bytes.Equal(previous, hash[:]) && has(previous)
	if len(mine) >= notification.MaxDevices && !has(hash[:]) && !replacing {
		return nil, ErrTooManyDevices
	}
	sealed, err := s.Enc.Encrypt([]byte(in.Token))
	if err != nil {
		return nil, err
	}
	if replacing {
		if err := s.Repo.DeleteOwnedByHash(ctx, userID, previous); err != nil {
			return nil, err
		}
	}
	sub := &entity.PushSubscription{
		UserID:    userID,
		TokenHash: hash[:],
		Token:     sealed,
		Label:     label,
		CreatedAt: s.Now(),
	}
	err = s.Repo.Save(ctx, sub)
	s.Audit.Record(ctx, "push.subscribe", "push_subscription", &sub.ID, label, err, "")
	if err != nil {
		return nil, err
	}
	return sub, nil
}
