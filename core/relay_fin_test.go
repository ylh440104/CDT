package cdt

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

type blockedHalfClosePeer struct {
	net.Conn
	dead <-chan struct{}
}

func (c blockedHalfClosePeer) HalfCloseDone() <-chan struct{} { return c.dead }
func (c blockedHalfClosePeer) CloseWrite() error              { return nil }

func TestTLSBridgeFINLostCarrierUnblocksDestination(t *testing.T) {
	a, aPeer := net.Pipe()
	b, bPeer := net.Pipe()
	defer a.Close()
	defer aPeer.Close()
	defer b.Close()
	defer bPeer.Close()
	dead := make(chan struct{})
	bridge := make(chan bool, 1)
	go func() {
		bridge <- bridgeHalfCloseWithGrace(blockedHalfClosePeer{a, dead}, blockedHalfClosePeer{b, nil}, 20*time.Millisecond)
	}()
	// The bridge reads these bytes from a and can never deliver to bPeer,
	// which intentionally doesn't read. The opposite direction is idle.
	if _, err := io.WriteString(aPeer, "buffered to slow destination"); err != nil {
		t.Fatal(err)
	}
	close(dead)
	select {
	case usedHalfClose := <-bridge:
		if !usedHalfClose {
			t.Fatal("half-close bridge not selected")
		}
	case <-time.After(time.Second):
		t.Fatal("carrier loss left both copying goroutines blocked")
	}
}

func TestTLSBridgeFINLostCarrierPreservesTail(t *testing.T) {
	a, aPeer := net.Pipe()
	b, bPeer := net.Pipe()
	defer a.Close()
	defer aPeer.Close()
	defer b.Close()
	defer bPeer.Close()
	dead := make(chan struct{})
	bridge := make(chan bool, 1)
	go func() {
		bridge <- bridgeHalfCloseWithGrace(blockedHalfClosePeer{a, dead}, blockedHalfClosePeer{b, nil}, time.Second)
	}()
	want := []byte("tail already accepted before carrier closure")
	if _, err := aPeer.Write(want); err != nil {
		t.Fatal(err)
	}
	close(dead)
	// If the bridge closed outright on carrier loss, this write would be
	// abandoned even though the local destination can still take the tail.
	got := make([]byte, len(want))
	bPeer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := io.ReadFull(bPeer, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("tail: %q, error %v", got, err)
	}
	aPeer.Close()
	bPeer.Close()
	select {
	case <-bridge:
	case <-time.After(time.Second):
		t.Fatal("bridge did not join after retaining tail")
	}
}
