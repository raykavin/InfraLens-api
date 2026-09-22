package credential

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/sshclient"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/infra/crypto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
)

// In-memory doubles; embedded interfaces panic on unexpected calls.

type memRepo struct {
	port.CredentialRepository
	mu   sync.Mutex
	rows map[uint]entity.Credential
	next uint
}

func (r *memRepo) Create(_ context.Context, c *entity.Credential) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.rows {
		if strings.EqualFold(x.Name, c.Name) {
			return errs.ErrConflict
		}
	}
	r.next++
	c.ID = r.next
	r.rows[c.ID] = *c
	return nil
}

func (r *memRepo) Update(_ context.Context, c *entity.Credential) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[c.ID] = *c
	return nil
}

func (r *memRepo) GetByID(_ context.Context, id uint) (*entity.Credential, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.rows[id]
	if !ok {
		return nil, errs.ErrNotFound
	}
	return &c, nil
}

func (r *memRepo) Delete(_ context.Context, id uint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rows, id)
	return nil
}

type servers struct {
	port.ServerRepository
	using map[uint][]entity.Server
}

func (s servers) ListByCredential(_ context.Context, id uint) ([]entity.Server, error) {
	return s.using[id], nil
}

type auditRepo struct {
	port.AuditRepository
	mu     sync.Mutex
	events []entity.AuditEvent
}

func (a *auditRepo) Insert(_ context.Context, e *entity.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, *e)
	return nil
}

type tx struct{}

func (tx) RunInTransaction(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type nopPublisher struct{}

func (nopPublisher) Publish(port.Event) {}

type nopLogger struct{}

func (l nopLogger) WithField(string, any) port.Logger     { return l }
func (l nopLogger) WithFields(map[string]any) port.Logger { return l }
func (l nopLogger) WithError(error) port.Logger           { return l }
func (nopLogger) Print(...any)                            {}
func (nopLogger) Debug(...any)                            {}
func (nopLogger) Info(...any)                             {}
func (nopLogger) Warn(...any)                             {}
func (nopLogger) Error(...any)                            {}
func (nopLogger) Fatal(...any)                            {}
func (nopLogger) Panic(...any)                            {}
func (nopLogger) Printf(string, ...any)                   {}
func (nopLogger) Debugf(string, ...any)                   {}
func (nopLogger) Infof(string, ...any)                    {}
func (nopLogger) Warnf(string, ...any)                    {}
func (nopLogger) Errorf(string, ...any)                   {}
func (nopLogger) Fatalf(string, ...any)                   {}
func (nopLogger) Panicf(string, ...any)                   {}

type env struct {
	svc   *Service
	repo  *memRepo
	audit *auditRepo
	using map[uint][]entity.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	enc, err := crypto.NewEncryptor(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		repo:  &memRepo{rows: map[uint]entity.Credential{}},
		audit: &auditRepo{},
		using: map[uint][]entity.Server{},
	}
	now := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	e.svc = &Service{
		Repo:    e.repo,
		Servers: servers{using: e.using},
		Keys:    sshclient.KeyManager{},
		Enc:     enc,
		Tx:      tx{},
		Audit: &audit.Recorder{
			Repo: e.audit,
			Log:  nopLogger{},
			Now:  now,
		},
		Events: nopPublisher{},
		Now:    now,
	}
	return e
}

func fieldOf(err error) string {
	var v *errs.ValidationError
	if errors.As(err, &v) && len(v.Fields) > 0 {
		return v.Fields[0].Field
	}
	return ""
}

func TestGenerate_StoresEncryptedUsableKeys(t *testing.T) {
	e := newEnv(t)
	list, err := e.svc.Generate(context.Background(), []NewCredential{{Name: "a"}, {
		Name:        "b",
		Description: "ci",
	}})
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %d", err, len(list))
	}
	c := list[0]
	if c.Algorithm != "ssh-ed25519" || !strings.HasPrefix(c.PublicKey, "ssh-ed25519 ") || !strings.HasPrefix(c.Fingerprint, "SHA256:") {
		t.Fatalf("%+v", c)
	}
	if bytes.Contains(c.EncryptedPrivateKey, []byte("PRIVATE KEY")) {
		t.Fatal("private key stored in clear")
	}
	auth, err := e.svc.Auth(&c)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(auth.PrivateKeyPEM)
	if err != nil || string(ssh.MarshalAuthorizedKey(signer.PublicKey())[:60]) != c.PublicKey[:60] {
		t.Fatalf("decrypted key does not match the public key: %v", err)
	}
	for _, ev := range e.audit.events {
		if strings.Contains(ev.Detail, "PRIVATE") {
			t.Fatal("secret in audit detail")
		}
	}
}

func TestGenerate_Validation(t *testing.T) {
	e := newEnv(t)
	many := make([]NewCredential, 21)
	for i := range many {
		many[i] = NewCredential{Name: strings.Repeat("x", i+1)}
	}
	for name, tc := range map[string]struct {
		items []NewCredential
		field string
	}{
		"empty":         {nil, "items"},
		"too many":      {many, "items"},
		"blank name":    {[]NewCredential{{Name: " "}}, "items[0].name"},
		"repeated name": {[]NewCredential{{Name: "a"}, {Name: "A"}}, "items[1].name"},
	} {
		if _, err := e.svc.Generate(context.Background(), tc.items); fieldOf(err) != tc.field {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func protectedKey(t *testing.T, passphrase string) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func TestImport_PassphraseProtectedKey(t *testing.T) {
	e := newEnv(t)
	key := protectedKey(t, "correct horse")
	cases := []struct {
		name       string
		key        []byte
		passphrase string
		field      string
	}{
		{"missing passphrase", key, "", "passphrase"},
		{"wrong passphrase", key, "nope", "passphrase"},
		{"garbage", []byte("not a key"), "", "private_key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.svc.Import(context.Background(), ImportInput{
				Name:       "x",
				PrivateKey: append([]byte(nil), tc.key...),
				Passphrase: []byte(tc.passphrase),
			})
			if fieldOf(err) != tc.field {
				t.Fatalf("err %v", err)
			}
		})
	}

	in := ImportInput{
		Name:       "legacy",
		PrivateKey: append([]byte(nil), key...),
		Passphrase: []byte("correct horse"),
	}
	c, err := e.svc.Import(context.Background(), in)
	if err != nil || c.Origin != entity.OriginImported {
		t.Fatalf("%v %+v", err, c)
	}
	if !bytes.Equal(in.PrivateKey, make([]byte, len(in.PrivateKey))) || !bytes.Equal(in.Passphrase, make([]byte, len(in.Passphrase))) {
		t.Fatal("input secrets not cleared")
	}
	auth, err := e.svc.Auth(c)
	if err != nil || len(auth.Passphrase) != 0 {
		t.Fatalf("stored key should be usable without the passphrase: %v", err)
	}
	if _, err := ssh.ParsePrivateKey(auth.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
}

func TestDisableDeleteAndRotate(t *testing.T) {
	e := newEnv(t)
	list, _ := e.svc.Generate(context.Background(), []NewCredential{{Name: "main"}})
	id := list[0].ID

	e.using[id] = []entity.Server{{Name: "web-01"}}
	if err := e.svc.Delete(context.Background(), id); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete in use: %v", err)
	}

	next, err := e.svc.CreateRotation(context.Background(), id)
	if err != nil || next.RotatedFromID == nil || *next.RotatedFromID != id || next.Fingerprint == list[0].Fingerprint {
		t.Fatalf("rotation %v %+v", err, next)
	}
	if old, _ := e.repo.GetByID(context.Background(), id); !old.IsActive() {
		t.Fatal("old credential disabled by the rotation")
	}

	c, err := e.svc.SetStatus(context.Background(), id, false)
	if err != nil || c.Status != vo.CredentialDisabled || c.DisabledAt == nil {
		t.Fatalf("%v %+v", err, c)
	}
	if _, err := e.svc.Auth(c); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled credential usable: %v", err)
	}
	if _, err := e.svc.CreateRotation(context.Background(), id); !errors.Is(err, ErrDisabled) {
		t.Fatalf("rotating a disabled credential: %v", err)
	}

	delete(e.using, id)
	if err := e.svc.Delete(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.repo.GetByID(context.Background(), id); !errors.Is(err, errs.ErrNotFound) {
		t.Fatal("not deleted")
	}
}
