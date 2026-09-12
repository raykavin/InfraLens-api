package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

func client() *Client {
	return &Client{
		ConnectTimeout: 2 * time.Second,
		CommandTimeout: 2 * time.Second,
	}
}

func TestKeyManager_GenerateAndReimport(t *testing.T) {
	km := KeyManager{}
	k, err := km.GenerateEd25519("infra lens key")
	if err != nil {
		t.Fatal(err)
	}
	if k.Algorithm != ssh.KeyAlgoED25519 || !strings.HasPrefix(k.Fingerprint, "SHA256:") ||
		!strings.HasSuffix(k.PublicKey, " infra-lens-key") {
		t.Fatalf("got %+v", k)
	}
	again, err := km.ImportPrivateKey(k.PrivateKeyPEM, nil, "x")
	if err != nil || again.Fingerprint != k.Fingerprint {
		t.Fatalf("reimport: %v %s != %s", err, again.Fingerprint, k.Fingerprint)
	}
}

func TestKeyManager_ImportWithPassphrase(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	encrypted := pem.EncodeToMemory(block)
	km := KeyManager{}

	if _, err := km.ImportPrivateKey(encrypted, nil, ""); !errors.Is(err, port.ErrPassphraseRequired) {
		t.Fatalf("missing passphrase: %v", err)
	}
	if _, err := km.ImportPrivateKey(encrypted, []byte("wrong"), ""); !errors.Is(err, port.ErrWrongPassphrase) && !errors.Is(err, port.ErrUnsupportedKey) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	k, err := km.ImportPrivateKey(encrypted, []byte("s3cret"), "")
	if err != nil {
		t.Fatal(err)
	}
	// The stored PEM is no longer passphrase-protected (it is encrypted at
	// rest with the master key instead).
	if _, err := ssh.ParsePrivateKey(k.PrivateKeyPEM); err != nil {
		t.Fatalf("re-encoded key not usable: %v", err)
	}
}

func TestKeyManager_RejectsWeakRSAAndGarbage(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	block, _ := ssh.MarshalPrivateKey(weak, "")
	if _, err := (KeyManager{}).ImportPrivateKey(pem.EncodeToMemory(block), nil, ""); !errors.Is(err, port.ErrUnsupportedKey) {
		t.Fatalf("weak RSA: %v", err)
	}
	if _, err := (KeyManager{}).ImportPrivateKey([]byte("not a key"), nil, ""); !errors.Is(err, port.ErrUnsupportedKey) {
		t.Fatalf("garbage: %v", err)
	}
}

func TestHostKey_ScanAndVerify(t *testing.T) {
	srv := newTestServer(t)
	srv.output = "@@loadavg\n0.1 0.2 0.3 1/1 1\n@@end\n"
	c := client()
	ctx := context.Background()

	info, err := c.ScanHostKey(ctx, "127.0.0.1", srv.port())
	if err != nil || info.Fingerprint != ssh.FingerprintSHA256(srv.hostKey.PublicKey()) {
		t.Fatalf("scan: %v %+v", err, info)
	}

	auth := port.SSHAuth{Password: srv.password}
	target := port.SSHTarget{
		Host: "127.0.0.1",
		Port: srv.port(),
		User: "monitor",
	}

	_, err = c.Collect(ctx, target, auth)
	var hk *port.HostKeyError
	if !errors.As(err, &hk) || hk.Status != vo.HostKeyUnknown || hk.Presented.Fingerprint != info.Fingerprint {
		t.Fatalf("unknown host must be refused: %v", err)
	}

	other, _ := (KeyManager{}).GenerateEd25519("")
	target.TrustedHostKey = other.PublicKey
	_, err = c.Collect(ctx, target, auth)
	if port.CategoryOf(err) != vo.ErrHostKeyMismatch {
		t.Fatalf("mismatch must be blocked: %v", err)
	}

	target.TrustedHostKey = info.Key
	snap, err := c.Collect(ctx, target, auth)
	if err != nil || snap.Load == nil || snap.Load[0] != 0.1 {
		t.Fatalf("trusted collect: %v %+v", err, snap)
	}
}

func TestCollect_Errors(t *testing.T) {
	srv := newTestServer(t)
	srv.output = "@@end\n"
	target := port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "monitor",
		TrustedHostKey: srv.trusted(),
	}
	ctx := context.Background()

	t.Run("authentication failure", func(t *testing.T) {
		_, err := client().Collect(ctx, target, port.SSHAuth{Password: "wrong"})
		if port.CategoryOf(err) != vo.ErrAuthFailed {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("empty output is a parse error", func(t *testing.T) {
		_, err := client().Collect(ctx, target, port.SSHAuth{Password: srv.password})
		if port.CategoryOf(err) != vo.ErrParse {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		closed := ln2port(ln.Addr().String())
		_ = ln.Close()
		_, err := client().Collect(ctx, port.SSHTarget{
			Host: "127.0.0.1",
			Port: closed,
			User: "x",
		}, port.SSHAuth{Password: "x"})
		if port.CategoryOf(err) != vo.ErrConnectionRefused {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("command timeout", func(t *testing.T) {
		slow := newTestServer(t)
		slow.delay = 3 * time.Second
		c := &Client{
			ConnectTimeout: 2 * time.Second,
			CommandTimeout: 200 * time.Millisecond,
		}
		start := time.Now()
		_, err := c.Collect(ctx, port.SSHTarget{
			Host:           "127.0.0.1",
			Port:           slow.port(),
			User:           "m",
			TrustedHostKey: slow.trusted(),
		},
			port.SSHAuth{Password: slow.password})
		if port.CategoryOf(err) != vo.ErrTimeout || time.Since(start) > 2*time.Second {
			t.Fatalf("got %v after %s", err, time.Since(start))
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		slow := newTestServer(t)
		slow.delay = 3 * time.Second
		cctx, cancel := context.WithCancel(ctx)
		time.AfterFunc(200*time.Millisecond, cancel)
		_, err := client().Collect(cctx, port.SSHTarget{
			Host:           "127.0.0.1",
			Port:           slow.port(),
			User:           "m",
			TrustedHostKey: slow.trusted(),
		},
			port.SSHAuth{Password: slow.password})
		if port.CategoryOf(err) != vo.ErrCanceled {
			t.Fatalf("got %v", err)
		}
	})
}

func TestInstallKey_PreservesContentAndIsIdempotent(t *testing.T) {
	srv := newTestServer(t)
	sshDir := filepath.Join(srv.home, ".ssh")
	existing := "# managed by someone else\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPTn6rh7Do7oVbAvo7Pf5WTZ1iB3hX5H6YQb0Y1Yf1Qp other@host"
	if err := os.MkdirAll(sshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	managed, _ := (KeyManager{}).GenerateEd25519("infra-lens")
	target := port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "deploy",
		TrustedHostKey: srv.trusted(),
	}
	access := port.SSHAuth{Password: srv.password}
	c := client()
	ctx := context.Background()

	if err := c.Verify(ctx, target, port.SSHAuth{PrivateKeyPEM: managed.PrivateKeyPEM}); port.CategoryOf(err) != vo.ErrAuthFailed {
		t.Fatalf("key must not work before install: %v", err)
	}

	added, err := c.InstallKey(ctx, target, access, managed.PublicKey)
	if err != nil || !added {
		t.Fatalf("install: %v added=%v", err, added)
	}
	content := string(srv.authorizedKeys(t))
	if !strings.HasPrefix(content, existing+"\n") || !strings.HasSuffix(content, managed.PublicKey+"\n") {
		t.Fatalf("content not preserved:\n%s", content)
	}

	added, err = c.InstallKey(ctx, target, access, managed.PublicKey)
	if err != nil || added || strings.Count(string(srv.authorizedKeys(t)), managed.PublicKey) != 1 {
		t.Fatalf("second install duplicated the key: %v added=%v", err, added)
	}

	assertMode(t, sshDir, 0o700)
	assertMode(t, filepath.Join(sshDir, "authorized_keys"), 0o600)

	if err := c.Verify(ctx, target, port.SSHAuth{PrivateKeyPEM: managed.PrivateKeyPEM}); err != nil {
		t.Fatalf("installed key does not authenticate: %v", err)
	}

	removed, err := c.RemoveKey(ctx, target, access, managed.PublicKey)
	if err != nil || !removed {
		t.Fatalf("remove: %v %v", err, removed)
	}
	if got := string(srv.authorizedKeys(t)); got != existing+"\n" {
		t.Fatalf("remove touched other lines:\n%q", got)
	}
}

func TestInstallKey_CreatesSSHDir(t *testing.T) {
	srv := newTestServer(t)
	managed, _ := (KeyManager{}).GenerateEd25519("")
	target := port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "deploy",
		TrustedHostKey: srv.trusted(),
	}
	if _, err := client().InstallKey(context.Background(), target, port.SSHAuth{Password: srv.password}, managed.PublicKey); err != nil {
		t.Fatal(err)
	}
	if got := string(srv.authorizedKeys(t)); got != managed.PublicKey+"\n" {
		t.Fatalf("got %q", got)
	}
	assertMode(t, filepath.Join(srv.home, ".ssh"), 0o700)
}

func TestInstallKey_PermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	srv := newTestServer(t)
	if err := os.Chmod(srv.home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(srv.home, 0o700) })
	managed, _ := (KeyManager{}).GenerateEd25519("")
	target := port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "deploy",
		TrustedHostKey: srv.trusted(),
	}
	_, err := client().InstallKey(context.Background(), target, port.SSHAuth{Password: srv.password}, managed.PublicKey)
	if !errors.Is(err, port.ErrRemotePermission) {
		t.Fatalf("got %v", err)
	}
}

func assertMode(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Fatalf("%s mode %o, want %o", p, fi.Mode().Perm(), want)
	}
}
