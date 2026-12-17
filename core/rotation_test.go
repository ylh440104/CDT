package cdt

import (
	"testing"
	"time"
)

func rotateSet(t *testing.T, at time.Time) *SecretSet {
	t.Helper()
	master := []byte("master-secret-0123456789abcdef")
	s, err := RotatingSecrets(master, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	s.setClock(func() time.Time { return at })
	return s
}

func TestRoundKeyDiffersPerRound(t *testing.T) {
	master := []byte("master-secret-0123456789abcdef")
	a := DeriveRoundKey(master, 100)
	b := DeriveRoundKey(master, 101)
	if string(a) == string(b) {
		t.Fatal("adjacent rounds produced the same key")
	}
	if string(DeriveRoundKey(master, 100)) != string(a) {
		t.Fatal("round key is not deterministic")
	}
}

func TestRotationWindowAcceptsNeighbours(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	server := rotateSet(t, base)
	cur, _ := server.Current()

	// same round: identical key
	same := rotateSet(t, base)
	if k, _ := same.Current(); string(k) != string(cur) {
		t.Fatal("same round must derive the same key")
	}

	// next round: server must still accept it through the window
	next := rotateSet(t, base.Add(time.Hour))
	if nk, _ := next.Current(); string(nk) == string(cur) {
		t.Fatal("next round should have a different key")
	} else {
		id := SecretID(nk)
		key, ok := server.Lookup(id)
		if !ok || string(key) != string(nk) {
			t.Fatal("server rejected the neighbouring round inside the window")
		}
	}

	// two rounds ahead: outside a window of 1
	far := rotateSet(t, base.Add(3*time.Hour))
	if fk, _ := far.Current(); true {
		if _, ok := server.Lookup(SecretID(fk)); ok {
			t.Fatal("server accepted a round outside the window")
		}
	}
}

func TestRotationRoundAdvances(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	s := rotateSet(t, base)
	r0 := s.Round()
	s.setClock(func() time.Time { return base.Add(time.Hour) })
	if r1 := s.Round(); r1 != r0+1 {
		t.Fatalf("round advanced from %d to %d", r0, r1)
	}
}

func TestRotatingHandshakeAcrossRounds(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	server := rotateSet(t, base)
	client := rotateSet(t, base.Add(time.Hour)) // client clock is one period ahead
	if st, err := handshake(t, client, server); st != "ok" {
		t.Fatalf("rotating handshake failed: %s %v", st, err)
	}
}

func TestRotatingHandshakeRejectsFarSkew(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	server := rotateSet(t, base)
	client := rotateSet(t, base.Add(6*time.Hour))
	if st, _ := handshake(t, client, server); st == "ok" {
		t.Fatal("handshake succeeded with a clock far outside the window")
	}
}
