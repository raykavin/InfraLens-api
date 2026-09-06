package sshclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// Client holds the timeouts shared by every SSH operation.
type Client struct {
	ConnectTimeout time.Duration
	CommandTimeout time.Duration

	mu sync.RWMutex // guards the timeouts against SetTimeouts
}

// SetTimeouts changes the timeouts of the next operations (settings
// changed at runtime); running operations keep theirs.
func (c *Client) SetTimeouts(connect, command time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ConnectTimeout, c.CommandTimeout = connect, command
}

func (c *Client) connectTimeout() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ConnectTimeout
}

func (c *Client) commandTimeout() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.CommandTimeout
}

// conn is an SSH client bound to a context: cancelling the context closes
// the underlying TCP connection, which unblocks any pending operation.
type conn struct {
	*ssh.Client
	stop func() bool
}

func (c *conn) Close() error {
	c.stop()
	return c.Client.Close()
}

func (c *Client) dial(ctx context.Context, t port.SSHTarget, auth port.SSHAuth) (*conn, error) {
	methods, err := authMethods(auth)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            t.User,
		Auth:            methods,
		HostKeyCallback: verifyHostKey(t.TrustedHostKey),
		Timeout:         c.connectTimeout(),
	}
	if algos := hostKeyAlgorithms(t.TrustedHostKey); algos != nil {
		// Ask for the trusted key type, otherwise a server with several
		// host keys could present another type and look like a mismatch.
		cfg.HostKeyAlgorithms = algos
	}
	return c.connect(ctx, t.Host, t.Port, cfg)
}

func (c *Client) connect(ctx context.Context, host string, p int, cfg *ssh.ClientConfig) (*conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(p))
	d := net.Dialer{Timeout: c.connectTimeout()}
	tcp, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, classify(ctx, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	// Bound the handshake; cleared once connected. Errors here surface on
	// the next read anyway.
	_ = tcp.SetDeadline(time.Now().Add(c.connectTimeout()))
	sc, chans, reqs, err := ssh.NewClientConn(tcp, addr, cfg)
	if err != nil {
		stop()
		_ = tcp.Close() // already failed; the close error adds nothing
		return nil, classify(ctx, err)
	}
	_ = tcp.SetDeadline(time.Time{}) // see above
	return &conn{
		Client: ssh.NewClient(sc, chans, reqs),
		stop:   stop,
	}, nil
}

// run executes a fixed command with the command timeout and returns its
// stdout (capped at limit bytes). Commands are constants of this package;
// no user input is ever interpolated into them.
func (c *Client) run(ctx context.Context, cl *conn, cmd string, limit int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.commandTimeout())
	defer cancel()
	sess, err := cl.NewSession()
	if err != nil {
		return nil, &port.SSHError{
			Category: vo.ErrCommandFailed,
			Err:      err,
		}
	}
	defer func() { _ = sess.Close() }() // EOF on an already closed session is expected
	out := &limitedBuffer{limit: limit}
	sess.Stdout = out
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = cl.Close()   // unblocks Run; the operation already failed
		runErr := <-done // wait for Run before reading its output buffer
		return out.Bytes(), classify(ctx, errors.Join(ctx.Err(), runErr))
	}
	var exitErr *ssh.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return out.Bytes(), &port.SSHError{
			Category: vo.ErrCommandFailed,
			Err:      err,
		}
	}
	return out.Bytes(), nil
}

// ScanHostKey connects without authenticating and returns the host key the
// server presents.
func (c *Client) ScanHostKey(ctx context.Context, host string, p int) (port.HostKeyInfo, error) {
	var presented ssh.PublicKey
	errCaptured := errors.New("host key captured")
	cfg := &ssh.ClientConfig{
		User: "infra-lens-scan",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			presented = key
			return errCaptured
		},
		Timeout: c.connectTimeout(),
	}
	cl, err := c.connect(ctx, host, p, cfg)
	if cl != nil {
		_ = cl.Close() // unreachable in practice: the callback always aborts
	}
	if presented != nil {
		return HostKeyInfo(presented), nil
	}
	if err == nil {
		err = &port.SSHError{
			Category: vo.ErrHandshake,
			Err:      errors.New("no host key presented"),
		}
	}
	return port.HostKeyInfo{}, err
}

func verifyHostKey(trusted string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if trusted == "" {
			return &port.HostKeyError{
				Status:    vo.HostKeyUnknown,
				Presented: HostKeyInfo(key),
			}
		}
		want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trusted))
		if err != nil || !bytes.Equal(want.Marshal(), key.Marshal()) {
			return &port.HostKeyError{
				Status:    vo.HostKeyMismatch,
				Presented: HostKeyInfo(key),
			}
		}
		return nil
	}
}

func hostKeyAlgorithms(trusted string) []string {
	if trusted == "" {
		return nil
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trusted))
	if err != nil {
		return nil
	}
	if key.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{key.Type()}
}

func authMethods(a port.SSHAuth) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if len(a.PrivateKeyPEM) > 0 {
		var signer ssh.Signer
		var err error
		if len(a.Passphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(a.PrivateKeyPEM, a.Passphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(a.PrivateKeyPEM)
		}
		if err != nil {
			return nil, &port.SSHError{
				Category: vo.ErrAuthFailed,
				Err:      errors.New("invalid private key or passphrase"),
			}
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		pw := a.Password
		methods = append(methods, ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			}))
	}
	if len(methods) == 0 {
		return nil, &port.SSHError{
			Category: vo.ErrNoCredential,
			Err:      errors.New("no authentication method"),
		}
	}
	return methods, nil
}

// classify maps a dial/handshake/command error to a category. The
// underlying error is kept for internal diagnostics only.
func classify(ctx context.Context, err error) error {
	var hk *port.HostKeyError
	if errors.As(err, &hk) {
		return hk
	}
	var se *port.SSHError
	if errors.As(err, &se) {
		return se
	}
	cat := vo.ErrUnknown
	var dnsErr *net.DNSError
	var netErr net.Error
	msg := err.Error()
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		cat = vo.ErrCanceled
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		cat = vo.ErrTimeout
	case errors.As(err, &dnsErr):
		cat = vo.ErrDNS
	case errors.Is(err, syscall.ECONNREFUSED):
		cat = vo.ErrConnectionRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		cat = vo.ErrNetworkUnreachable
	case errors.As(err, &netErr) && netErr.Timeout():
		cat = vo.ErrTimeout
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "no supported methods remain"):
		cat = vo.ErrAuthFailed
	case strings.HasPrefix(msg, "ssh: handshake failed"), errors.Is(err, net.ErrClosed):
		cat = vo.ErrHandshake
	}
	return &port.SSHError{
		Category: cat,
		Err:      fmt.Errorf("ssh: %w", err),
	}
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil // drop the excess without failing the session
}
