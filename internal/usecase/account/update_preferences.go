package account

import (
	"bytes"
	"context"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

// UpdatePreferences sets the given keys; a null value removes the key.
func (s *Service) UpdatePreferences(ctx context.Context, userID uint, patch port.Preferences) (Preferences, error) {
	verr := &errs.ValidationError{}
	if len(patch) == 0 {
		verr.Add("values", "is required")
	}
	for k, v := range patch {
		switch {
		case !keyPattern.MatchString(k):
			verr.Add("values", "invalid preference key")
		case len(v) > maxValueSize:
			verr.Add("values."+k, "is too large")
		}
	}
	if err := verr.OrNil(); err != nil {
		return Preferences{}, err
	}
	var out Preferences
	err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		doc, _, err := s.Repo.GetForUpdate(ctx, userID)
		if err != nil {
			return err
		}
		for k, v := range patch {
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				delete(doc, k)
			} else {
				doc[k] = v
			}
		}
		size := 0
		for _, v := range doc {
			size += len(v)
		}
		if len(doc) > maxKeys || size > maxDocSize {
			return errs.Invalid("values", "is too large")
		}
		at := s.Now()
		out = wrap(doc, at)
		return s.Repo.Save(ctx, userID, doc, at)
	})
	return out, err
}
