package sshclient

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/raykavin/infra-lens/internal/port"
)

// KeyManager implements port.KeyManager with golang.org/x/crypto/ssh.
type KeyManager struct{}

var _ port.KeyManager = KeyManager{}

// GenerateEd25519 creates a new Ed25519 key pair.
func (KeyManager) GenerateEd25519(comment string) (port.KeyMaterial, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return port.KeyMaterial{}, fmt.Errorf("generate ed25519: %w", err)
	}
	return material(priv, comment)
}

// ImportPrivateKey parses a PEM private key (OpenSSH, PKCS#1, PKCS#8 or
// SEC1), decrypting it with passphrase when needed, and re-encodes it as an
// unencrypted OpenSSH key; the caller encrypts it at rest and the
// passphrase is not kept.
func (KeyManager) ImportPrivateKey(pemBytes, passphrase []byte, comment string) (port.KeyMaterial, error) {
	raw, err := ssh.ParseRawPrivateKey(pemBytes)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if len(passphrase) == 0 {
			return port.KeyMaterial{}, port.ErrPassphraseRequired
		}
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
		if errors.Is(err, x509.IncorrectPasswordError) ||
			(err != nil && strings.Contains(err.Error(), "decryption password incorrect")) {
			return port.KeyMaterial{}, port.ErrWrongPassphrase
		}
	}
	if err != nil {
		return port.KeyMaterial{}, port.ErrUnsupportedKey
	}
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		return material(*k, comment)
	case ed25519.PrivateKey, *ecdsa.PrivateKey:
		return material(k, comment)
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return port.KeyMaterial{}, fmt.Errorf("%w: RSA keys must have at least 2048 bits", port.ErrUnsupportedKey)
		}
		return material(k, comment)
	}
	return port.KeyMaterial{}, port.ErrUnsupportedKey
}

func material(priv any, comment string) (port.KeyMaterial, error) {
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return port.KeyMaterial{}, fmt.Errorf("%w: %w", port.ErrUnsupportedKey, err)
	}
	comment = sanitizeComment(comment)
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return port.KeyMaterial{}, fmt.Errorf("marshal private key: %w", err)
	}
	pub := signer.PublicKey()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		line += " " + comment
	}
	return port.KeyMaterial{
		PrivateKeyPEM: pem.EncodeToMemory(block),
		PublicKey:     line,
		Fingerprint:   ssh.FingerprintSHA256(pub),
		Algorithm:     pub.Type(),
	}, nil
}

// sanitizeComment keeps the authorized_keys comment a single token.
func sanitizeComment(c string) string {
	return strings.Join(strings.Fields(c), "-")
}

// HostKeyInfo describes a host key.
func HostKeyInfo(key ssh.PublicKey) port.HostKeyInfo {
	return port.HostKeyInfo{
		Key:         strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		Fingerprint: ssh.FingerprintSHA256(key),
		Algorithm:   key.Type(),
	}
}
