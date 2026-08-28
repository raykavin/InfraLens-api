package crypto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/raykavin/gobox/secure"

	"github.com/raykavin/infra-lens/internal/port"
)

// KeySize is the master key length (AES-256).
const KeySize = 32

// ErrInvalidMasterKey is returned when the key is not 32 bytes in base64.
var ErrInvalidMasterKey = errors.New("the master key must be 32 random bytes encoded in base64 (e.g. openssl rand -base64 32)")

// NewEncryptor decodes the master key from value or, when value is empty,
// from the file at path, and returns an AES-256-GCM encryptor. The key is
// never logged and the error never includes it.
func NewEncryptor(value, path string) (port.Encryptor, error) {
	if value == "" {
		b, err := os.ReadFile(path) //nolint:gosec // path comes from the operator's config
		if err != nil {
			return nil, fmt.Errorf("read master key file: %w", err)
		}
		value = string(b)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(key) != KeySize {
		return nil, ErrInvalidMasterKey
	}
	enc, err := secure.NewAESGCMEncryptor(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("build encryptor: %w", err)
	}
	return enc, nil
}
