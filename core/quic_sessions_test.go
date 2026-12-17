package cdt

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

func testQUICSessions(t *testing.T) (*QUICListener, *SecretSet) {
	t.Helper()
	sec, err := NewSecretSet(bytes.Repeat([]byte{'q'}, 32))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ListenQUICSessions("127.0.0.1:0", testCert(t), "cdt-test", &Shaper{}, sec, NewBondRegistry())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, sec
}

func awaitQUICSession(t *testing.T, l *QUICListener) *Session {
	t.Helper()
	result := make(chan *Session, 1)
	go func() {
		s, _ := l.AcceptSession()
		result <- s
	}()
	select {
	case s := <-result:
		if s == nil {
			t.Fatal("QUIC session listener closed unexpectedly")
		}
		t.Cleanup(s.Close)
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("ready QUIC session was not accepted")
		return nil
	}
}

func TestQUICSessionsPermitIndependentClientSetup(t *testing.T) {
	l, sec := testQUICSessions(t)
	client := func() *Session {
		t.Helper()
		c, err := DialQUIC(l.Addr().String(), "localhost", "cdt-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		s, err := NewSessionSet(c, &Shaper{}, sec, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}

	// This valid client has authenticated but hasn't opened a local stream.
	// Another client's session should be ready before it has to do so.
	pending := client()
	ready := client()
	if _, err := ready.OpenStream([]byte("ready")); err != nil {
		t.Fatal(err)
	}
	accept := awaitQUICSession(t, l)
	st, err := accept.AcceptStream()
	if err != nil || string(st.Open()) != "ready" {
		t.Fatalf("ready stream: %v", err)
	}

	if _, err := pending.OpenStream([]byte("later")); err != nil {
		t.Fatal(err)
	}
	accept = awaitQUICSession(t, l)
	st, err = accept.AcceptStream()
	if err != nil || string(st.Open()) != "later" {
		t.Fatalf("later stream: %v", err)
	}
}

func TestQUICSessionsBondSubsequentLane(t *testing.T) {
	l, sec := testQUICSessions(t)
	if _, err := AcceptQUIC(l); err == nil {
		t.Fatal("raw accept should fail promptly on a session listener")
	}
	conns, err := DialQUICMulti(l.Addr().String(), "localhost", "cdt-test", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 2 {
		t.Fatalf("got %d QUIC lanes, want 2", len(conns))
	}
	for _, c := range conns {
		t.Cleanup(func() { c.Close() })
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
	}
	s, err := NewSessionMulti(conns[0], &Shaper{}, sec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.AddPath(conns[1], sec, true); err != nil {
		t.Fatal(err)
	}
	remote := awaitQUICSession(t, l)
	deadline := time.Now().Add(3 * time.Second)
	for len(remote.snapshot()) != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := len(remote.snapshot()); n != 2 {
		t.Fatalf("got %d server lanes, want 2", n)
	}
	l.Close()
	if _, err := l.AcceptSession(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after close: %v", err)
	}
}
