package cdt

import (
	"net"
	"testing"
	"time"
)

func mustSet(t *testing.T, keys ...string) *SecretSet {
	t.Helper()
	var bs [][]byte
	for _, k := range keys {
		bs = append(bs, []byte(k))
	}
	s, err := NewSecretSet(bs...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSecretIDDeterministic(t *testing.T) {
	a := SecretID([]byte("0123456789abcdef"))
	b := SecretID([]byte("0123456789abcdef"))
	c := SecretID([]byte("0123456789abcdeX"))
	if a != b {
		t.Fatal("id is not stable")
	}
	if a == c {
		t.Fatal("different secrets share an id")
	}
}

func TestSecretSetLookupAndOrder(t *testing.T) {
	s := mustSet(t, "new-secret-00000001", "old-secret-00000001")
	if s.Len() != 2 {
		t.Fatalf("len %d", s.Len())
	}
	cur, _ := s.Current()
	if string(cur) != "new-secret-00000001" {
		t.Fatal("current is not the newest")
	}
	got, ok := s.Lookup(SecretID([]byte("old-secret-00000001")))
	if !ok || string(got) != "old-secret-00000001" {
		t.Fatal("lookup failed for old secret")
	}
	if _, ok := s.Lookup([SecretIDLen]byte{9, 9, 9, 9}); ok {
		t.Fatal("unknown id accepted")
	}
	if _, err := NewSecretSet(); err == nil {
		t.Fatal("empty set accepted")
	}
	if _, err := NewSecretSet([]byte("short")); err == nil {
		t.Fatal("short secret accepted")
	}
}

type pipeConn struct{ net.Conn }

func (p pipeConn) Ping() error { return nil }

func handshake(t *testing.T, clientSet, serverSet *SecretSet) (string, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := NewSessionSet(pipeConn{c2}, nil, serverSet, false)
		errCh <- err
	}()
	done := make(chan struct{})
	var clientErr error
	go func() {
		_, cerr := NewSessionSet(pipeConn{c1}, nil, clientSet, true)
		clientErr = cerr
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("handshake hung")
	}
	if clientErr != nil {
		return "client-failed", clientErr
	}
	select {
	case err := <-errCh:
		if err != nil {
			return "server-failed", err
		}
	case <-time.After(4 * time.Second):
		t.Fatal("server handshake hung")
	}
	return "ok", nil
}

func TestHandshakeWithRotatedSecret(t *testing.T) {
	t.Setenv("CDT_HS_STRICT", "")
	oldK := "old-secret-aaaaaaaaaaaa"
	newK := "new-secret-bbbbbbbbbbbb"
	server := mustSet(t, newK, oldK)
	// client still on the old secret: must still connect during the window
	if st, err := handshake(t, mustSet(t, oldK), server); st != "ok" {
		t.Fatalf("old secret rejected: %s %v", st, err)
	}
	// client on the new secret: also fine
	if st, err := handshake(t, mustSet(t, newK), server); st != "ok" {
		t.Fatalf("new secret rejected: %s %v", st, err)
	}
}

func TestHandshakeRejectsUnknownSecret(t *testing.T) {
	server := mustSet(t, "new-secret-cccccccccccc")
	if st, _ := handshake(t, mustSet(t, "wrong-secret-dddddddddddd"), server); st == "ok" {
		t.Fatal("unknown secret was accepted")
	}
}

func TestTokenRotationAcceptsOld(t *testing.T) {
	oldK := "old-secret-eeeeeeeeeeee"
	newK := "new-secret-ffffffffffff"
	server := mustSet(t, newK, oldK)
	tok := MakeTokenSet(mustSet(t, oldK))
	if !CheckAndMarkTokenSet(server, tok, "1.2.3.4") {
		t.Fatal("token from old secret rejected")
	}
	if CheckAndMarkTokenSet(server, "bogus-token", "1.2.3.5") {
		t.Fatal("bogus token accepted")
	}
}

func TestSIDRotationAcceptsOld(t *testing.T) {
	oldK := "old-secret-gggggggggggg"
	newK := "new-secret-hhhhhhhhhhhh"
	server := mustSet(t, newK, oldK)
	sid := MakeSIDSet(mustSet(t, oldK), "www.example.com")
	if !CheckAndMarkSIDSet(server, "www.example.com", sid, "1.2.3.4") {
		t.Fatal("sid from old secret rejected")
	}
	if CheckAndMarkSIDSet(server, "www.example.com", sid, "1.2.3.4") {
		t.Fatal("replayed sid accepted")
	}
}
