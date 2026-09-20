package credential

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// ImportInput is an existing private key. Passphrase is used only to
// decrypt the key during this call and is never stored.
type ImportInput struct {
	Name        string
	Description string
	PrivateKey  []byte
	Passphrase  []byte
}

// Import parses, validates and stores an existing private key.
func (s *Service) Import(ctx context.Context, in ImportInput) (*entity.Credential, error) {
	defer clear(in.PrivateKey)
	defer clear(in.Passphrase)
	v := &errs.ValidationError{}
	validateText(v, "name", in.Name, true, 100)
	validateText(v, "description", in.Description, false, 500)
	if len(in.PrivateKey) == 0 {
		v.Add("private_key", "is required")
	} else if len(in.PrivateKey) > 32*1024 {
		v.Add("private_key", "is too large")
	}
	if err := v.OrNil(); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	m, err := s.Keys.ImportPrivateKey(in.PrivateKey, in.Passphrase, "infra-lens:"+name)
	switch {
	case errors.Is(err, port.ErrPassphraseRequired):
		return nil, errs.Invalid("passphrase", "this key is protected; enter its passphrase")
	case errors.Is(err, port.ErrWrongPassphrase):
		return nil, errs.Invalid("passphrase", "the passphrase is incorrect")
	case errors.Is(err, port.ErrUnsupportedKey):
		return nil, errs.Invalid("private_key", "unsupported or invalid private key (Ed25519, ECDSA or RSA >= 2048 bits in PEM/OpenSSH format)")
	case err != nil:
		return nil, err
	}
	enc, err := s.encrypt(m)
	if err != nil {
		return nil, fmt.Errorf("encrypt private key: %w", err)
	}
	c := &entity.Credential{
		Name:                name,
		Description:         strings.TrimSpace(in.Description),
		Algorithm:           m.Algorithm,
		PublicKey:           m.PublicKey,
		Fingerprint:         m.Fingerprint,
		Origin:              entity.OriginImported,
		Status:              vo.CredentialActive,
		EncryptedPrivateKey: enc,
	}
	err = s.Repo.Create(ctx, c)
	s.Audit.Record(ctx, "credential.import", "credential", &c.ID, name, err, m.Fingerprint)
	if err != nil {
		return nil, err
	}
	s.changed(c.ID)
	return c, nil
}
