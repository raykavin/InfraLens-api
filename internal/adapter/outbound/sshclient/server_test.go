package sshclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// testServer is an in-process SSH server: it authenticates public keys
// against <home>/.ssh/authorized_keys (like sshd), accepts one password,
// answers exec requests with a canned output and serves SFTP rooted at
// home.
type testServer struct {
	addr     string
	hostKey  ssh.Signer
	home     string
	password string
	output   string
	delay    time.Duration
	// exec, when set, handles exec requests itself; it returns the exit
	// status.
	exec func(cmd string, ch ssh.Channel) uint32

	mu    sync.Mutex
	execs []string
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{
		hostKey:  signer,
		home:     t.TempDir(),
		password: "initial-secret",
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == s.password {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			content, _ := os.ReadFile(filepath.Join(s.home, ".ssh", "authorized_keys"))
			if hasKey(content, key) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	return s
}

func (s *testServer) port() int { return ln2port(s.addr) }

func ln2port(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	var n int
	for _, ch := range p {
		n = n*10 + int(ch-'0')
	}
	return n
}

func (s *testServer) trusted() string { return HostKeyInfo(s.hostKey.PublicKey()).Key }

func (s *testServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range requests {
				switch req.Type {
				case "exec":
					_ = req.Reply(true, nil)
					cmd := string(req.Payload[4:])
					s.mu.Lock()
					s.execs = append(s.execs, cmd)
					s.mu.Unlock()
					var status uint32
					switch {
					case s.exec != nil:
						status = s.exec(cmd, ch)
					case cmd != "true":
						time.Sleep(s.delay)
						_, _ = ch.Write([]byte(s.output))
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
					return
				case "subsystem":
					_ = req.Reply(true, nil)
					srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.home))
					if err == nil {
						_ = srv.Serve()
					}
					return
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

func (s *testServer) authorizedKeys(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.home, ".ssh", "authorized_keys"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b
}
