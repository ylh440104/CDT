package cdt

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func localQUIC(t *testing.T) *QUICListener {
	t.Helper()
	l, err := ListenQUIC("127.0.0.1:0", testCert(t), "cdt-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestQUICListenerCloseUnblocksAccept(t *testing.T) {
	l := localQUIC(t)
	addr := l.Addr().(*net.UDPAddr)
	done := make(chan error, 1)
	go func() { _, err := AcceptQUIC(l); done <- err }()
	for i := 0; i < 2; i++ {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept did not return after listener close")
	}
	// The socket was provided by CDT, not by the QUIC library.
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("UDP port still in use: %v", err)
	}
	c.Close()
}

func TestQUICMultiLaneLifetime(t *testing.T) {
	l := localQUIC(t)
	client, err := DialQUICMulti(l.Addr().String(), "localhost", "cdt-test", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range client {
		t.Cleanup(func() { c.Close() })
	}
	if len(client) != 2 {
		t.Fatalf("got %d lanes", len(client))
	}
	var server []Conn
	for i, c := range client {
		if _, err := c.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		accepted := make(chan Conn, 1)
		go func() { remote, _ := AcceptQUIC(l); accepted <- remote }()
		select {
		case remote := <-accepted:
			if remote == nil {
				t.Fatal("listener stopped early")
			}
			t.Cleanup(func() { remote.Close() })
			remote.SetReadDeadline(time.Now().Add(3 * time.Second))
			var b [1]byte
			if _, err := io.ReadFull(remote, b[:]); err != nil || int(b[0]) != i {
				t.Fatalf("lane %d: read %v, err=%v", i, b, err)
			}
			server = append(server, remote)
		case <-time.After(3 * time.Second):
			t.Fatal("accept timed out")
		}
	}
	// A repeated close must not release a sibling's reference on either side.
	for i := 0; i < 2; i++ {
		server[0].Close()
		client[0].Close()
	}
	if _, err := server[1].Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	client[1].SetReadDeadline(time.Now().Add(3 * time.Second))
	var buf [2]byte
	if _, err := io.ReadFull(client[1], buf[:]); err != nil || string(buf[:]) != "ok" {
		t.Fatalf("sibling lost: %q err=%v", buf, err)
	}
	client[1].Close()
	server[1].Close()
}
