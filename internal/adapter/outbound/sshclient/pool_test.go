package sshclient

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

const fullOutput = "@@loadavg\n0.10 0.20 0.30 1/100 42\n@@end\n"

func collectServer(t *testing.T) (*testServer, port.SSHTarget) {
	t.Helper()
	srv := newTestServer(t)
	srv.output = fullOutput
	return srv, port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "monitor",
		TrustedHostKey: srv.trusted(),
	}
}

func persistentClient() *Client {
	c := client()
	c.SetConnections(true, time.Minute, time.Hour)
	return c
}

func collect(t *testing.T, c *Client, target port.SSHTarget, auth port.SSHAuth) {
	t.Helper()
	if _, err := c.Collect(context.Background(), target, auth); err != nil {
		t.Fatal(err)
	}
}

// eventually fails the test unless cond holds within two seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

// closedByClient reports whether the client side ended the n-th login.
func closedByClient(srv *testServer, n int) func() bool {
	srv.mu.Lock()
	sc := srv.conns[n]
	srv.mu.Unlock()
	done := make(chan struct{})
	go func() { _ = sc.Wait(); close(done) }()
	return func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
}

func TestCollect_NewConnectionAtEveryCollectionByDefault(t *testing.T) {
	srv, target := collectServer(t)
	c := client()
	auth := port.SSHAuth{Password: srv.password}
	collect(t, c, target, auth)
	collect(t, c, target, auth)
	if n := srv.logins(); n != 2 {
		t.Fatalf("%d logins, want one per collection", n)
	}
	eventually(t, "the connection of a collection stays open", closedByClient(srv, 1))
}

func TestCollect_PersistentReusesOneConnection(t *testing.T) {
	srv, target := collectServer(t)
	c := persistentClient()
	defer c.Close()
	auth := port.SSHAuth{Password: srv.password}
	for range 3 {
		collect(t, c, target, auth)
	}
	if n := srv.logins(); n != 1 {
		t.Fatalf("%d logins, want 1", n)
	}
	srv.change(func() {
		if len(srv.execs) != 3 {
			t.Errorf("commands %d, want 3", len(srv.execs))
		}
	})
}

func TestCollect_PersistentReconnectsAfterTheServerClosedTheConnection(t *testing.T) {
	srv, target := collectServer(t)
	c := persistentClient()
	defer c.Close()
	auth := port.SSHAuth{Password: srv.password}
	collect(t, c, target, auth)
	srv.dropAll() // sshd restarted between two collections
	collect(t, c, target, auth)
	collect(t, c, target, auth)
	if n := srv.logins(); n != 2 {
		t.Fatalf("%d logins, want 2 (one reconnection, then reuse)", n)
	}
}

func TestCollect_PersistentReconnectsWhenTheCredentialChanges(t *testing.T) {
	srv, target := collectServer(t)
	c := persistentClient()
	defer c.Close()
	collect(t, c, target, port.SSHAuth{Password: srv.password})
	srv.change(func() { srv.password = "rotated-secret" })
	collect(t, c, target, port.SSHAuth{Password: "rotated-secret"})
	if n := srv.logins(); n != 2 {
		t.Fatalf("%d logins, want a new one for the new credential", n)
	}
	eventually(t, "the connection of the old credential stays open", closedByClient(srv, 0))
}

func TestCollect_PersistentConnectionIsReplacedAfterItsMaximumAge(t *testing.T) {
	srv, target := collectServer(t)
	c := client()
	c.SetConnections(true, 20*time.Millisecond, 150*time.Millisecond)
	defer c.Close()
	auth := port.SSHAuth{Password: srv.password}
	collect(t, c, target, auth)
	collect(t, c, target, auth) // still young: reused, keepalives answered meanwhile
	if n := srv.logins(); n != 1 {
		t.Fatalf("%d logins before the maximum age", n)
	}
	eventually(t, "an idle connection outlives its maximum age", closedByClient(srv, 0))
	collect(t, c, target, auth)
	if n := srv.logins(); n != 2 {
		t.Fatalf("%d logins, want a new one after the maximum age", n)
	}
}

func TestSetConnections_TurningPersistenceOffClosesTheConnections(t *testing.T) {
	srv, target := collectServer(t)
	c := persistentClient()
	auth := port.SSHAuth{Password: srv.password}
	collect(t, c, target, auth)
	c.SetConnections(false, time.Minute, time.Hour)
	eventually(t, "the persistent connection stays open", closedByClient(srv, 0))
	collect(t, c, target, auth)
	collect(t, c, target, auth)
	if n := srv.logins(); n != 3 {
		t.Fatalf("%d logins, want one per collection again", n)
	}
}

func TestCollect_PersistentConcurrentCollectionsShareTheConnection(t *testing.T) {
	srv, target := collectServer(t)
	c := persistentClient()
	defer c.Close()
	auth := port.SSHAuth{Password: srv.password}
	collect(t, c, target, auth)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, err := c.Collect(context.Background(), target, auth)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := srv.logins(); n != 1 {
		t.Fatalf("%d logins, want the open connection shared", n)
	}
}

func TestCollect_PersistentCommandTimeoutClosesTheConnection(t *testing.T) {
	srv, target := collectServer(t)
	c := persistentClient()
	defer c.Close()
	auth := port.SSHAuth{Password: srv.password}
	collect(t, c, target, auth)
	srv.change(func() { srv.delay = time.Second })
	c.SetTimeouts(2*time.Second, 100*time.Millisecond)
	if _, err := c.Collect(context.Background(), target, auth); err == nil {
		t.Fatal("a command past its timeout succeeded")
	}
	eventually(t, "a connection with a stuck command is kept", closedByClient(srv, 0))
	srv.change(func() { srv.delay = 0 })
	collect(t, c, target, auth)
	if n := srv.logins(); n != 2 {
		t.Fatalf("%d logins, want a new connection after the timeout", n)
	}
}

func TestCollectDocker_PersistentEndsTheAPIStreamAndSharesTheConnection(t *testing.T) {
	srv, _ := dockerServer(t, "@@api 1.45\n")
	target := port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "monitor",
		TrustedHostKey: srv.trusted(),
	}
	c := persistentClient()
	defer c.Close()
	auth := port.SSHAuth{Password: srv.password}
	for range 2 {
		if _, err := c.CollectDocker(context.Background(), target, auth); err != nil {
			t.Fatal(err)
		}
		eventually(t, "docker dial-stdio keeps running after the collection", func() bool { return srv.running() == 0 })
	}
	if n := srv.logins(); n != 1 {
		t.Fatalf("%d logins, want 1", n)
	}
}
