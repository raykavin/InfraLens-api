package keyinstall

import (
	"context"
	"errors"
	"testing"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

func TestBulkInstall_StartsOnePerServerAndSkipsTheRest(t *testing.T) {
	e := newEnv(t)
	key := []byte("temporary-private-key")
	res, err := e.svc.StartBulkInstall(context.Background(), BulkInstallRequest{
		ServerIDs:        []uint{7, 7, 99},
		CredentialID:     2,
		Access:           Access{PrivateKey: key},
		UseForMonitoring: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Wait()
	if len(res.Operations) != 1 || len(res.Skipped) != 1 || res.Skipped[0].Reason != SkipNotFound {
		t.Fatalf("result %+v", res)
	}
	op, _ := e.svc.Get(res.Operations[0].ID)
	if op.Status != OpSucceeded || op.RemoteUser != "monitor" {
		t.Fatalf("op %+v (empty remote user must default to the server's user)", op)
	}
	// The operation got an intact copy; the caller's buffer is wiped.
	if len(e.ssh.seenKeys) == 0 || e.ssh.seenKeys[0] != "temporary-private-key" {
		t.Fatalf("operation received %q", e.ssh.seenKeys)
	}
	for _, b := range key {
		if b != 0 {
			t.Fatal("temporary private key not cleared")
		}
	}
}

func TestBulkInstall_SkipsUntrustedHostsAndRejectsBadRequests(t *testing.T) {
	e := newEnv(t)
	e.servers.srv.HostKeyStatus = vo.HostKeyUnknown
	res, err := e.svc.StartBulkInstall(context.Background(), BulkInstallRequest{
		ServerIDs:    []uint{7},
		CredentialID: 2,
		RemoteUser:   "deploy",
		Access:       Access{Password: "x"},
	})
	if err != nil || len(res.Operations) != 0 || res.Skipped[0].Reason != SkipHostKeyPending {
		t.Fatalf("%v %+v", err, res)
	}

	for name, req := range map[string]BulkInstallRequest{
		"no access": {
			ServerIDs:    []uint{7},
			CredentialID: 2,
		},
		"no servers": {
			CredentialID: 2,
			Access:       Access{Password: "x"},
		},
		"too many": {
			ServerIDs:    make([]uint, MaxBulkServers+1),
			CredentialID: 2,
			Access:       Access{Password: "x"},
		},
		"unknown key": {
			ServerIDs:    []uint{7},
			CredentialID: 42,
			Access:       Access{Password: "x"},
		},
	} {
		if name == "too many" {
			for i := range req.ServerIDs {
				req.ServerIDs[i] = uint(i + 1)
			}
		}
		if _, err := e.svc.StartBulkInstall(context.Background(), req); !errors.Is(err, errs.ErrValidation) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if len(e.ssh.accesses) != 0 {
		t.Fatal("skipped or rejected requests must not connect")
	}
}
