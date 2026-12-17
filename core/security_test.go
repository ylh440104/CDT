package cdt

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestHKDFLength(t *testing.T) {
	a := hkdf([]byte("ikm"), []byte("salt"), []byte("info"), 64)
	if len(a) != 64 {
		t.Fatalf("len %d", len(a))
	}
	b := hkdf([]byte("ikm"), []byte("salt"), []byte("info"), 64)
	if !bytes.Equal(a, b) {
		t.Fatal("hkdf not deterministic")
	}
	c := hkdf([]byte("ikm2"), []byte("salt"), []byte("info"), 64)
	if bytes.Equal(a, c) {
		t.Fatal("hkdf ignores ikm")
	}
}

func TestSealedStreamRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	k1 := bytes.Repeat([]byte{1}, 32)
	k2 := bytes.Repeat([]byte{2}, 32)
	init, err := newSealed(c1, k1, k2, true)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newSealed(c2, k1, k2, false)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("attack-surface-check")
	go func() {
		init.Write(msg)
	}()
	buf := make([]byte, len(msg))
	resp2 := make([]byte, len(msg))
	if _, err := io.ReadAtLeast(resp, buf, len(msg)); err != nil {
		t.Fatal(err)
	}
	copy(resp2, buf)
	if !bytes.Equal(resp2, msg) {
		t.Fatalf("got %q", resp2)
	}
}

func TestPeerSigRejectsWrongSecret(t *testing.T) {
	ts := time.Now().Unix()
	sig := peerSig([]byte("k1"), "key", ts, "nonce")
	if sig != peerSig([]byte("k1"), "key", ts, "nonce") {
		t.Fatal("not deterministic")
	}
	if sig == peerSig([]byte("k2"), "key", ts, "nonce") {
		t.Fatal("sig does not depend on secret")
	}
	if sig == peerSig([]byte("k1"), "other", ts, "nonce") {
		t.Fatal("sig does not depend on key")
	}
	if sig == peerSig([]byte("k1"), "key", ts+1, "nonce") {
		t.Fatal("sig does not depend on timestamp")
	}
}

func TestReplayGuardOnce(t *testing.T) {
	g := newGuard(time.Minute)
	if !g.firstUse("a") {
		t.Fatal("first use rejected")
	}
	if g.firstUse("a") {
		t.Fatal("replay accepted")
	}
	if !g.firstUse("b") {
		t.Fatal("distinct key rejected")
	}
}

func TestSIDReplayRejected(t *testing.T) {
	sec := []byte("s")
	sid := MakeSID(sec, "a.example")
	if !CheckAndMarkSID(sec, "a.example", sid, "1.2.3.4") {
		t.Fatal("valid sid rejected")
	}
	if CheckAndMarkSID(sec, "a.example", sid, "1.2.3.4") {
		t.Fatal("replayed sid accepted")
	}
	if !CheckAndMarkSID(sec, "a.example", sid, "5.6.7.8") {
		t.Fatal("other ip rejected")
	}
}

func TestTokenReplayRejected(t *testing.T) {
	sec := []byte("s")
	tok := MakeToken(sec)
	if !CheckAndMarkToken(sec, tok, "1.1.1.1") {
		t.Fatal("valid token rejected")
	}
	if CheckAndMarkToken(sec, tok, "1.1.1.1") {
		t.Fatal("replayed token accepted")
	}
}
