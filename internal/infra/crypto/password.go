package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id hashes passwords with argon2id (RFC 9106) into the PHC string
// format ("$argon2id$v=19$m=…,t=…,p=…$salt$hash"), which carries its
// parameters: hashes made with older parameters keep verifying.
type Argon2id struct {
	// Memory in KiB, Time (passes) and Threads of new hashes.
	Memory  uint32
	Time    uint32
	Threads uint8
}

// DefaultArgon2id follows the RFC 9106 recommendation for constrained
// memory: 64 MiB, 3 passes, 2 lanes.
var DefaultArgon2id = Argon2id{Memory: 64 * 1024, Time: 3, Threads: 2}

const (
	saltLength = 16
	keyLength  = 32
)

var b64 = base64.RawStdEncoding

// Hash returns the PHC string of password with a random salt.
func (a Argon2id) Hash(password string) (string, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, a.Time, a.Memory, a.Threads, keyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, a.Memory, a.Time, a.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify checks password against a PHC string made by Hash.
func (a Argon2id) Verify(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, passes uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &threads); err != nil ||
		memory == 0 || memory > 1<<20 || passes == 0 || passes > 16 || threads == 0 {
		return false // malformed, or costs no hash of ours has (a stored value tampered with)
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) < 16 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, passes, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
