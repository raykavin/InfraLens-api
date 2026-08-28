package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewEncryptor(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, KeySize))
	file := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(file, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, build := range map[string]func() (any, error){
		"env value": func() (any, error) { return NewEncryptor(key, "") },
		"file":      func() (any, error) { return NewEncryptor("", file) },
	} {
		t.Run(name, func(t *testing.T) {
			e, err := build()
			if err != nil {
				t.Fatal(err)
			}
			enc := e.(interface {
				Encrypt([]byte) ([]byte, error)
				Decrypt([]byte) ([]byte, error)
			})
			ct, _ := enc.Encrypt([]byte("private key"))
			if bytes.Contains(ct, []byte("private key")) {
				t.Fatal("plaintext visible in ciphertext")
			}
			if pt, err := enc.Decrypt(ct); err != nil || string(pt) != "private key" {
				t.Fatalf("round trip: %q %v", pt, err)
			}
		})
	}

	short := base64.StdEncoding.EncodeToString([]byte("too short"))
	for _, bad := range []string{"not base64!", short} {
		_, err := NewEncryptor(bad, "")
		if !errors.Is(err, ErrInvalidMasterKey) || strings.Contains(err.Error(), bad) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := NewEncryptor("", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}
