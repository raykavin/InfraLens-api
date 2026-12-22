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

// Client holds the timeouts shared by every SSH operation and, when the
// collections keep their connections open, the pool of those connections.
// The zero value opens a new connection for every operation.
type Client struct {
	ConnectTimeout time.Duration
	CommandTimeout time.Duration

	mu                sync.RWMutex // guards the fields above and below against the setters
	persistent        bool
	keepalive, maxAge time.Duration

	pool pool
}

// SetTimeouts changes the timeouts of the next operations (settings
// changed at runtime); running operations keep theirs.
func (c *Client) SetTimeouts(connect, command time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ConnectTimeout, c.CommandTimeout = connect, command
}

// SetConnections chooses how the collections connect: a new connection
// for each one, or (persistent) one connection per account kept open,
// checked every keepalive and replaced by a new login after maxAge.
// Turning persistence off closes the open connections once their running
// operations end.
func (c *Client) SetConnections(persistent bool, keepalive, maxAge time.Duration) {
	c.mu.Lock()
	c.persistent, c.keepalive, c.maxAge = persistent, keepalive, maxAge
	c.mu.Unlock()
	if !persistent {
		c.pool.closeAll()
	}
}

// Close ends the persistent connections (shutdown, after the collectors
// stopped).
func (c *Client) Close() { c.pool.closeAll() }

func (c *Client) connections() (persistent bool, keepalive, maxAge time.Duration) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.persistent, c.keepalive, c.maxAge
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
	methods, forget, err := authMethods(auth)
	if err != nil {
		return nil, err
	}
	// The client keeps its configuration for the life of the connection;
	// the parsed key and password are only needed to log in.
	defer forget()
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

// errSessionOpen marks a connection that could not open a session: on a
// reused connection, usually one the server closed since its last use.
var errSessionOpen = errors.New("open ssh session")

// run executes a fixed command with the command timeout and returns its
// stdout (capped at limit bytes). Commands are constants of this package;
// no user input is ever interpolated into them.
func (c *Client) run(ctx context.Context, l *lease, cmd string, limit int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.commandTimeout())
	defer cancel()
	// A session that doesn't open or a command that doesn't end in time
	// leaves the connection unusable; closing it unblocks both.
	stop := context.AfterFunc(ctx, l.broken)
	defer stop()
	sess, err := l.NewSession()
	if err != nil {
		if ctx.Err() != nil {
			return nil, classify(ctx, err)
		}
		return nil, &port.SSHError{
			Category: vo.ErrCommandFailed,
			Err:      fmt.Errorf("%w: %w", errSessionOpen, err),
		}
	}
	defer func() { _ = sess.Close() }() // EOF on an already closed session is expected
	out := &limitedBuffer{limit: limit}
	sess.Stdout = out
	// Run returns once the output is copied, also when the connection is
	// closed under it, so the buffer is safe to read afterwards.
	err = sess.Run(cmd)
	var exitErr *ssh.ExitError
	switch {
	case err == nil, errors.As(err, &exitErr):
		return out.Bytes(), nil
	case ctx.Err() != nil:
		return out.Bytes(), classify(ctx, errors.Join(ctx.Err(), err))
	}
	return out.Bytes(), &port.SSHError{
		Category: vo.ErrCommandFailed,
		Err:      err,
	}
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

// authMethods returns the authentication methods of a and forget, which
// drops the parsed key and the password they read. Call forget once the
// handshake is over.
func authMethods(a port.SSHAuth) (methods []ssh.AuthMethod, forget func(), err error) {
	var cred struct {
		signers  []ssh.Signer
		password string
	}
	forget = func() { cred.signers, cred.password = nil, "" }
	if len(a.PrivateKeyPEM) > 0 {
		var signer ssh.Signer
		if len(a.Passphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(a.PrivateKeyPEM, a.Passphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(a.PrivateKeyPEM)
		}
		if err != nil {
			return nil, forget, &port.SSHError{
				Category: vo.ErrAuthFailed,
				Err:      errors.New("invalid private key or passphrase"),
			}
		}
		cred.signers = []ssh.Signer{signer}
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) { return cred.signers, nil }))
	}
	if a.Password != "" {
		cred.password = a.Password
		methods = append(methods, ssh.PasswordCallback(func() (string, error) { return cred.password, nil }),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = cred.password
				}
				return answers, nil
			}))
	}
	if len(methods) == 0 {
		return nil, forget, &port.SSHError{
			Category: vo.ErrNoCredential,
			Err:      errors.New("no authentication method"),
		}
	}
	return methods, forget, nil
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
