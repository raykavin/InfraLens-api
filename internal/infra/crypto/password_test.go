package crypto

import (
	"strings"
	"testing"
)

func TestArgon2id_HashesAndVerifies(t *testing.T) {
	a := Argon2id{Memory: 8 * 1024, Time: 1, Threads: 1} // cheap for tests
	h, err := a.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") || strings.Contains(h, "correct horse") {
		t.Fatalf("hash %q", h)
	}
	if !a.Verify(h, "correct horse battery") || a.Verify(h, "correct horse batterY") {
		t.Fatal("verification")
	}
	again, _ := a.Hash("correct horse battery")
	if again == h {
		t.Fatal("the same password hashed twice must differ (salt)")
	}
	// A hash made with other parameters keeps verifying.
	if !DefaultArgon2id.Verify(h, "correct horse battery") {
		t.Fatal("parameters are read from the hash")
	}
}

func TestArgon2id_NeverMatchesBadHashes(t *testing.T) {
	a := Argon2id{Memory: 8 * 1024, Time: 1, Threads: 1}
	for _, h := range []string{"", "plain", "$argon2i$v=19$m=8192,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "$argon2id$v=19$m=8192,t=1,p=1$!!$!!"} {
		if a.Verify(h, "") || a.Verify(h, "plain") {
			t.Errorf("%q matched", h)
		}
	}
}
