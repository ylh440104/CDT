package cdt

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// testConn adapts a net.Conn to the Conn interface the session expects.
type testConn struct{ net.Conn }

func (c testConn) Ping() error { return nil }

// TestSessionMultipathRoundTrip attaches a second connection to one session and
// moves data across both. Successful reassembly of the payload proves the paths
// are interleaving and the frame sequence is repairing the order.
func TestSessionMultipathRoundTrip(t *testing.T) {
	secret := []byte("multipath-test-secret")
	set, err := NewSecretSet(secret)
	if err != nil {
		t.Fatal(err)
	}
	sh := &Shaper{Profile: "bulk"}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reg := NewBondRegistry()

	const size = 1 << 20
	serverDone := make(chan error, 1)
	go func() {
		// Accept the primary connection, then the one that attaches to it.
		c1, aerr := ln.Accept()
		if aerr != nil {
			serverDone <- aerr
			return
		}
		srv, aerr := NewSessionBonded(testConn{c1}, sh, set, reg)
		if aerr != nil {
			serverDone <- aerr
			return
		}
		if srv == nil {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		c2, aerr := ln.Accept()
		if aerr != nil {
			serverDone <- aerr
			return
		}
		attached, aerr := NewSessionBonded(testConn{c2}, sh, set, reg)
		if aerr != nil {
			serverDone <- aerr
			return
		}
		if attached != nil {
			serverDone <- io.ErrUnexpectedEOF
			return
		}

		st, serr := srv.AcceptStream()
		if serr != nil {
			serverDone <- serr
			return
		}
		got := make([]byte, size)
		if _, rerr := io.ReadFull(st, got); rerr != nil {
			serverDone <- rerr
			return
		}
		for i := range got {
			if got[i] != byte(i*31) {
				serverDone <- io.ErrUnexpectedEOF
				return
			}
		}
		serverDone <- nil
	}()

	dial := func() Conn {
		c, derr := net.Dial("tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		return testConn{c}
	}
	cli, err := NewSessionMulti(dial(), sh, set)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Open the stream first: the server only returns from its constructor once
	// it has read the first frame, which is what lets it accept the next
	// connection and attach it.
	st, err := cli.OpenStream([]byte("example.com:443"))
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.AddPath(dial(), set, true); err != nil {
		t.Fatalf("add path: %v", err)
	}

	// Give the attach time to register before the bulk data starts.
	time.Sleep(150 * time.Millisecond)
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	written := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, werr := st.Write(payload)
		if werr != nil {
			t.Logf("write stopped after %d: %v", n, werr)
		}
		written = n
	}()

	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("server side: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("timeout waiting for server")
	}
	wg.Wait()
	if written != size {
		t.Fatalf("wrote %d of %d bytes", written, size)
	}
}

func TestSessionSinglePathUnchanged(t *testing.T) {
	secret := []byte("single-path-secret")
	set, err := NewSecretSet(secret)
	if err != nil {
		t.Fatal(err)
	}
	sh := &Shaper{Profile: "bulk"}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reg := NewBondRegistry()

	done := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			done <- aerr
			return
		}
		srv, aerr := NewSessionBonded(testConn{c}, sh, set, reg)
		if aerr != nil || srv == nil {
			done <- io.ErrUnexpectedEOF
			return
		}
		st, serr := srv.AcceptStream()
		if serr != nil {
			done <- serr
			return
		}
		buf := make([]byte, 5)
		_, rerr := io.ReadFull(st, buf)
		done <- rerr
	}()

	c, derr := net.Dial("tcp", ln.Addr().String())
	if derr != nil {
		t.Fatal(derr)
	}
	cli, err := NewSessionSet(testConn{c}, sh, set, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	st, err := cli.OpenStream([]byte("example.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("single path: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
}
