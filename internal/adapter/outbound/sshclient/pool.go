package sshclient

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/raykavin/infra-lens/internal/port"
)

// lease is an SSH connection lent to one operation: a new connection
// closed at the end, or a persistent one given back to the pool.
type lease struct {
	*ssh.Client
	// reused says the connection served earlier operations, so a session
	// that doesn't open may only mean the server closed it since.
	reused bool
	end    func() // the operation is over
	broken func() // the connection is unusable: close it now
}

func single(cn *conn) *lease {
	closeConn := func() { _ = cn.Close() } // best effort: the operation already ended or failed
	return &lease{Client: cn.Client, end: closeConn, broken: closeConn}
}

// borrow runs op over a connection to t: a new one, or with persistent
// connections the account's open one. A reused connection that no longer
// opens a session is replaced once by a new login.
func (c *Client) borrow(ctx context.Context, t port.SSHTarget, auth port.SSHAuth, op func(*lease) error) error {
	l, err := c.acquire(ctx, t, auth)
	if err != nil {
		return err
	}
	err = op(l)
	if l.reused && errors.Is(err, errSessionOpen) && ctx.Err() == nil {
		l.broken()
		l.end()
		if l, err = c.acquire(ctx, t, auth); err != nil {
			return err
		}
		err = op(l)
	}
	l.end()
	return err
}

func (c *Client) acquire(ctx context.Context, t port.SSHTarget, auth port.SSHAuth) (*lease, error) {
	persistent, _, maxAge := c.connections()
	if !persistent {
		cn, err := c.dial(ctx, t, auth)
		if err != nil {
			return nil, err
		}
		return single(cn), nil
	}
	account := t.User + "@" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	key := c.pool.key(t, auth)
	if pc := c.pool.get(account, key, maxAge); pc != nil {
		return c.lend(ctx, pc, true), nil
	}
	cn, err := c.dial(ctx, t, auth)
	if err != nil {
		return nil, err
	}
	// From now on the connection outlives the operation that opened it.
	if !cn.stop() {
		_ = cn.Client.Close() // the context ended with the handshake; the connection is already closing
		return nil, classify(ctx, ctx.Err())
	}
	pc := c.pool.put(account, key, cn.Client)
	go c.watch(pc)
	return c.lend(ctx, pc, false), nil
}

// lend binds a pooled connection to one operation. Like a new connection,
// it is closed if the operation outlives its context, so a command stuck
// on a dead network never holds the collection.
func (c *Client) lend(ctx context.Context, pc *pooled, reused bool) *lease {
	stop := context.AfterFunc(ctx, func() { c.pool.drop(pc) })
	return &lease{
		Client: pc.cl,
		reused: reused,
		end: func() {
			stop()
			c.pool.release(pc)
		},
		broken: func() { c.pool.drop(pc) },
	}
}

// watch checks a pooled connection, idle or busy, every keepalive
// interval: one that doesn't answer within the connect timeout is closed,
// and one older than its maximum age leaves the pool (closed once its
// running operations end).
func (c *Client) watch(pc *pooled) {
	for {
		_, keepalive, maxAge := c.connections()
		if keepalive <= 0 {
			keepalive = defaultKeepalive // not configured (the settings require at least 5s)
		}
		select {
		case <-pc.done:
			return
		case <-time.After(keepalive):
		}
		if c.pool.expire(pc, maxAge) {
			return
		}
		deadline := time.AfterFunc(c.connectTimeout(), func() { _ = pc.cl.Close() }) // no answer: unblocks the request
		_, _, err := pc.cl.SendRequest("keepalive@openssh.com", true, nil)
		deadline.Stop()
		if err != nil {
			c.pool.drop(pc)
			return
		}
	}
}

const defaultKeepalive = 15 * time.Second

// pooled is one persistent connection.
type pooled struct {
	cl      *ssh.Client
	account string // user@host:port
	key     string // what it was opened with (see pool.key)
	created time.Time
	done    chan struct{} // closed when the connection ends

	// Guarded by pool.mu.
	users   int
	retired bool // out of the pool: closed when its last user ends
}

// pool holds the persistent connections, one per account. The zero value
// is ready to use.
type pool struct {
	mu     sync.Mutex
	conns  map[string]*pooled
	secret []byte // HMAC key of the connection keys, random per process
}

// key identifies what a connection was opened with: the target, its
// trusted host key and the credential. A new credential or host key opens
// a new connection. Secrets enter only an HMAC under a per-process key.
func (p *pool) key(t port.SSHTarget, a port.SSHAuth) string {
	p.mu.Lock()
	if p.secret == nil {
		p.secret = make([]byte, 32)
		_, _ = rand.Read(p.secret) // never fails (crypto/rand aborts the process instead)
	}
	h := hmac.New(sha256.New, p.secret)
	p.mu.Unlock()
	var n [8]byte
	for _, part := range [][]byte{[]byte(t.Host), []byte(strconv.Itoa(t.Port)), []byte(t.User),
		[]byte(t.TrustedHostKey), a.PrivateKeyPEM, a.Passphrase, []byte(a.Password)} {
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:]) // length-prefixed, so parts can't run into each other
		h.Write(part)
	}
	return string(h.Sum(nil))
}

// get returns the account's open connection, counted as in use, if it
// was opened with key and is younger than maxAge. Any other connection of
// the account leaves the pool.
func (p *pool) get(account, key string, maxAge time.Duration) *pooled {
	p.mu.Lock()
	defer p.mu.Unlock()
	pc := p.conns[account]
	if pc == nil {
		return nil
	}
	select {
	case <-pc.done:
		p.retireLocked(pc)
		return nil
	default:
	}
	if pc.key != key || time.Since(pc.created) >= maxAge {
		p.retireLocked(pc)
		return nil
	}
	pc.users++
	return pc
}

// put adds a new connection, in use by its caller, replacing any other
// of the account (two operations may have connected at the same time).
func (p *pool) put(account, key string, cl *ssh.Client) *pooled {
	pc := &pooled{
		cl:      cl,
		account: account,
		key:     key,
		created: time.Now(),
		done:    make(chan struct{}),
		users:   1,
	}
	p.mu.Lock()
	if p.conns == nil {
		p.conns = map[string]*pooled{}
	}
	if old := p.conns[account]; old != nil {
		p.retireLocked(old)
	}
	p.conns[account] = pc
	p.mu.Unlock()
	go func() {
		_ = cl.Wait() // the connection ended; why is not needed
		close(pc.done)
		p.drop(pc)
	}()
	return pc
}

// release ends one use of pc.
func (p *pool) release(pc *pooled) {
	p.mu.Lock()
	pc.users--
	closeNow := pc.retired && pc.users == 0
	p.mu.Unlock()
	if closeNow {
		_ = pc.cl.Close() // retired: nobody uses it any more
	}
}

// expire retires pc once it is older than maxAge and reports whether it
// did.
func (p *pool) expire(pc *pooled, maxAge time.Duration) bool {
	if time.Since(pc.created) < maxAge {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retireLocked(pc)
	return true
}

// drop closes pc at once, used or not, and takes it out of the pool.
func (p *pool) drop(pc *pooled) {
	p.mu.Lock()
	p.removeLocked(pc)
	pc.retired = true
	p.mu.Unlock()
	_ = pc.cl.Close() // already broken or no longer wanted
}

// closeAll retires every connection: idle ones close now, busy ones when
// their operations end.
func (p *pool) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pc := range p.conns {
		p.retireLocked(pc)
	}
}

func (p *pool) retireLocked(pc *pooled) {
	p.removeLocked(pc)
	pc.retired = true
	if pc.users == 0 {
		go func() { _ = pc.cl.Close() }() // closing may block on the network; not under the lock
	}
}

func (p *pool) removeLocked(pc *pooled) {
	if p.conns[pc.account] == pc {
		delete(p.conns, pc.account)
	}
}
