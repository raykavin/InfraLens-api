package entity

import (
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Credential is an SSH key pair managed by the platform. It is a plain key
// pair installed in authorized_keys, not a CA-signed certificate.
//
// EncryptedPrivateKey holds the OpenSSH private key encrypted with the
// master key. It never leaves the backend: presenters must not map it.
// Passphrases of imported keys are used only to decrypt the key during the
// import and are never stored.
type Credential struct {
	BaseModel
	Name                string
	Description         string
	Algorithm           string // e.g. ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256
	PublicKey           string // authorized_keys line
	Fingerprint         string // SHA256:...
	Origin              string // generated | imported
	Status              vo.CredentialStatus
	EncryptedPrivateKey []byte `json:"-"`
	// RotatedFromID points to the credential this one replaced, if any.
	RotatedFromID *uint
	DisabledAt    *time.Time
}

// Credential origins.
const (
	OriginGenerated = "generated"
	OriginImported  = "imported"
)

// IsActive reports whether the platform may use the credential.
func (c Credential) IsActive() bool { return c.Status == vo.CredentialActive }
