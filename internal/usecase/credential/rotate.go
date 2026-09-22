package credential

import (
	"context"
	"fmt"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// CreateRotation generates the successor key pair of a credential. The old
// credential stays active: servers switch to the new one only after it is
// installed and verified on each of them (see keyinstall).
func (s *Service) CreateRotation(ctx context.Context, oldID uint) (*entity.Credential, error) {
	old, err := s.Repo.GetByID(ctx, oldID)
	if err != nil {
		return nil, err
	}
	if !old.IsActive() {
		return nil, ErrDisabled
	}
	name := fmt.Sprintf("%s (rotated %s)", strings.TrimSpace(old.Name), s.Now().Format("2006-01-02 15:04"))
	m, err := s.Keys.GenerateEd25519("infra-lens:" + old.Name)
	if err != nil {
		return nil, err
	}
	enc, err := s.encrypt(m)
	if err != nil {
		return nil, fmt.Errorf("encrypt private key: %w", err)
	}
	c := &entity.Credential{
		Name:                name,
		Description:         old.Description,
		Algorithm:           m.Algorithm,
		PublicKey:           m.PublicKey,
		Fingerprint:         m.Fingerprint,
		Origin:              entity.OriginGenerated,
		Status:              vo.CredentialActive,
		EncryptedPrivateKey: enc,
		RotatedFromID:       &old.ID,
	}
	err = s.Repo.Create(ctx, c)
	s.Audit.Record(ctx, "credential.rotate", "credential", &old.ID, old.Name, err, "successor "+m.Fingerprint)
	if err != nil {
		return nil, err
	}
	s.changed(c.ID)
	return c, nil
}
