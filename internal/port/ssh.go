package port

import (
	"context"
	"errors"

	"github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// SSHTarget identifies a remote account and the host identity expected.
type SSHTarget struct {
	Host string
	Port int
	User string
	// TrustedHostKey is the trusted host key (authorized_keys format).
	// Empty means the host is unknown: connections are refused with a
	// HostKeyError until an operator confirms the presented key.
	TrustedHostKey string
}

// SSHAuth carries decrypted secrets for one operation. Values live only in
// memory for the duration of the call and are never logged or persisted.
type SSHAuth struct {
	PrivateKeyPEM []byte
	Passphrase    []byte // only for a temporary, passphrase-protected key
	Password      string
}

// HostKeyInfo describes a host public key.
type HostKeyInfo struct {
	Key         string // authorized_keys format
	Fingerprint string // SHA256:...
	Algorithm   string
}

// HostKeyError is returned when the server identity is not trusted.
type HostKeyError struct {
	Status    vo.HostKeyStatus // unknown or mismatch
	Presented HostKeyInfo
}

func (e *HostKeyError) Error() string { return "ssh host key " + string(e.Status) }

// SSHError carries the classified category of an SSH failure. Err is for
// internal diagnostics only; clients receive Category.Message().
type SSHError struct {
	Category vo.ErrorCategory
	Err      error
}

func (e *SSHError) Error() string { return string(e.Category) + ": " + e.Err.Error() }
func (e *SSHError) Unwrap() error { return e.Err }

// ErrRemotePermission is returned when the remote user cannot write its
// ~/.ssh or authorized_keys.
var ErrRemotePermission = errors.New("remote user has no permission to install the key")

// CategoryOf extracts the error category of an SSH error.
func CategoryOf(err error) vo.ErrorCategory {
	if err == nil {
		return vo.ErrNone
	}
	var hk *HostKeyError
	if errors.As(err, &hk) {
		if hk.Status == vo.HostKeyMismatch {
			return vo.ErrHostKeyMismatch
		}
		return vo.ErrHostKeyUnknown
	}
	var se *SSHError
	if errors.As(err, &se) {
		return se.Category
	}
	return vo.ErrUnknown
}

// MetricsCollector reads one snapshot from a server.
type MetricsCollector interface {
	Collect(ctx context.Context, target SSHTarget, auth SSHAuth) (monitoring.Snapshot, error)
}

// HostKeyScanner reads the host key a server presents without
// authenticating.
type HostKeyScanner interface {
	ScanHostKey(ctx context.Context, host string, port int) (HostKeyInfo, error)
}

// KeyInstaller manages a public key in a remote authorized_keys file
// through SFTP.
type KeyInstaller interface {
	// InstallKey appends publicKey to ~/.ssh/authorized_keys of the account
	// authenticated by access, preserving the existing content. added is
	// false when the key was already present.
	InstallKey(ctx context.Context, target SSHTarget, access SSHAuth, publicKey string) (added bool, err error)
	// RemoveKey removes every line authorizing publicKey; removed is false
	// when it was not present.
	RemoveKey(ctx context.Context, target SSHTarget, access SSHAuth, publicKey string) (removed bool, err error)
	// Verify opens a new connection with auth and runs a no-op command.
	Verify(ctx context.Context, target SSHTarget, auth SSHAuth) error
}

// KeyMaterial is a parsed or generated key pair.
type KeyMaterial struct {
	PrivateKeyPEM []byte // unencrypted OpenSSH PEM, to be encrypted at rest
	PublicKey     string // authorized_keys line
	Fingerprint   string
	Algorithm     string
}

// Key import errors.
var (
	ErrPassphraseRequired = errors.New("the private key is protected by a passphrase")
	ErrWrongPassphrase    = errors.New("the passphrase does not decrypt the private key")
	ErrUnsupportedKey     = errors.New("unsupported or invalid private key")
)

// KeyManager generates and parses key pairs.
type KeyManager interface {
	GenerateEd25519(comment string) (KeyMaterial, error)
	ImportPrivateKey(pemBytes, passphrase []byte, comment string) (KeyMaterial, error)
}

// Encryptor protects secrets at rest with the master key.
type Encryptor interface {
	Encrypt(plaintext []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}
