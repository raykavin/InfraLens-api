package credential

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

// ErrInUse is returned when deleting a credential still associated with
// servers.
var ErrInUse = errors.New("credential is associated with servers")

// ErrDisabled is returned when a disabled credential is used.
var ErrDisabled = errors.New("credential is disabled")

// Service holds the credential use cases.
type Service struct {
	Repo     port.CredentialRepository
	Servers  port.ServerRepository
	Installs port.KeyInstallationRepository
	Keys     port.KeyManager
	Enc      port.Encryptor
	Tx       port.TransactionRunner
	Audit    *audit.Recorder
	Events   port.EventPublisher
	Now      func() time.Time
}

// Detail is a credential with its usage. It never carries the private key
// in clear.
type Detail struct {
	Credential    entity.Credential
	Servers       []entity.Server
	Installations []entity.KeyInstallation
}

const maxBatch = 20

func validateText(v *errs.ValidationError, field, value string, required bool, max int) {
	value = strings.TrimSpace(value)
	switch {
	case required && value == "":
		v.Add(field, "is required")
	case utf8.RuneCountInString(value) > max:
		v.Add(field, "is too long")
	}
}

func (s *Service) changed(id uint) {
	s.Events.Publish(port.Event{
		Type: port.EventCredentialChanged,
		ID:   idString(id),
		At:   s.Now(),
	})
}

func idString(id uint) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + id%10)
		id /= 10
		if id == 0 {
			return string(b[i:])
		}
	}
}

// encrypt stores the private key encrypted and clears the clear copy.
func (s *Service) encrypt(m port.KeyMaterial) ([]byte, error) {
	defer clear(m.PrivateKeyPEM)
	return s.Enc.Encrypt(m.PrivateKeyPEM)
}

// Auth decrypts the private key of an active credential for one SSH
// operation. The caller must clear PrivateKeyPEM when done.
func (s *Service) Auth(c *entity.Credential) (port.SSHAuth, error) {
	if !c.IsActive() {
		return port.SSHAuth{}, ErrDisabled
	}
	pemBytes, err := s.Enc.Decrypt(c.EncryptedPrivateKey)
	if err != nil {
		return port.SSHAuth{}, err
	}
	return port.SSHAuth{PrivateKeyPEM: pemBytes}, nil
}
