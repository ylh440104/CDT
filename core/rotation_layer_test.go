package cdt

import (
	"testing"
	"time"
)

// Two independently constructed rotating sets using the real clock must agree.
func TestRotatingSetsAgreeOnRealClock(t *testing.T) {
	master := []byte("master-secret-0123456789abcdef")
	a, err := RotatingSecrets(master, 24*time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := RotatingSecrets(master, 24*time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	ka, ida := a.Current()
	kb, idb := b.Current()
	if string(ka) != string(kb) || ida != idb {
		t.Fatal("same master and round produced different keys")
	}
	if _, ok := a.Lookup(idb); !ok {
		t.Fatal("set could not look up its own peer id")
	}
}

func TestRotatingSIDMatches(t *testing.T) {
	master := []byte("master-secret-0123456789abcdef")
	client, _ := RotatingSecrets(master, 24*time.Hour, 1)
	server, _ := RotatingSecrets(master, 24*time.Hour, 1)
	sid := MakeSIDSet(client, "www.example.com")
	if !CheckAndMarkSIDSet(server, "www.example.com", sid, "1.2.3.4") {
		t.Fatal("rotating SID rejected")
	}
}

func TestRotatingTokenMatches(t *testing.T) {
	master := []byte("master-secret-0123456789abcdef")
	client, _ := RotatingSecrets(master, 24*time.Hour, 1)
	server, _ := RotatingSecrets(master, 24*time.Hour, 1)
	tok := MakeTokenSet(client)
	if !CheckAndMarkTokenSet(server, tok, "1.2.3.4") {
		t.Fatal("rotating token rejected")
	}
}

func TestRotatingRoundNumberConsistent(t *testing.T) {
	master := []byte("master-secret-0123456789abcdef")
	a, _ := RotatingSecrets(master, 10*time.Second, 1)
	b, _ := RotatingSecrets(master, 10*time.Second, 1)
	if a.Round() != b.Round() {
		t.Fatalf("round mismatch: %d vs %d", a.Round(), b.Round())
	}
	if a.Len() != 3 {
		t.Fatalf("window 1 should expose 3 rounds, got %d", a.Len())
	}
}
