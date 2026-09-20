package credential

import (
	"context"
	"fmt"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// NewCredential names one key pair to generate.
type NewCredential struct {
	Name        string
	Description string
}

// Generate creates one or several Ed25519 key pairs in one transaction.
func (s *Service) Generate(ctx context.Context, items []NewCredential) ([]entity.Credential, error) {
	v := &errs.ValidationError{}
	if len(items) == 0 || len(items) > maxBatch {
		v.Add("items", fmt.Sprintf("must contain between 1 and %d credentials", maxBatch))
	}
	seen := map[string]bool{}
	for i, it := range items {
		field := fmt.Sprintf("items[%d].name", i)
		validateText(v, field, it.Name, true, 100)
		validateText(v, fmt.Sprintf("items[%d].description", i), it.Description, false, 500)
		key := strings.ToLower(strings.TrimSpace(it.Name))
		if seen[key] {
			v.Add(field, "is repeated")
		}
		seen[key] = true
	}
	if err := v.OrNil(); err != nil {
		return nil, err
	}

	out := make([]entity.Credential, 0, len(items))
	err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		for _, it := range items {
			name := strings.TrimSpace(it.Name)
			m, err := s.Keys.GenerateEd25519("infra-lens:" + name)
			if err != nil {
				return err
			}
			enc, err := s.encrypt(m)
			if err != nil {
				return fmt.Errorf("encrypt private key: %w", err)
			}
			c := entity.Credential{
				Name:                name,
				Description:         strings.TrimSpace(it.Description),
				Algorithm:           m.Algorithm,
				PublicKey:           m.PublicKey,
				Fingerprint:         m.Fingerprint,
				Origin:              entity.OriginGenerated,
				Status:              vo.CredentialActive,
				EncryptedPrivateKey: enc,
			}
			if err := s.Repo.Create(ctx, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	for _, c := range out {
		s.Audit.Record(ctx, "credential.generate", "credential", &c.ID, c.Name, err, c.Fingerprint)
	}
	if err != nil {
		s.Audit.Record(ctx, "credential.generate", "credential", nil, fmt.Sprintf("%d key pair(s)", len(items)), err, "")
		return nil, err
	}
	for _, c := range out {
		s.changed(c.ID)
	}
	return out, nil
}
