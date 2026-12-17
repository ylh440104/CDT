package cdt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Exercise the real session handshake, frame codec and flow-control loop.
// net.Pipe deliberately provides no transport buffering.
func muxPair(t testing.TB) (*Session, *Session) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	key := []byte("local-multiplex-fixture")
	type result struct {
		s   *Session
		err error
	}
	ready := make(chan result, 1)
	go func() {
		s, err := NewSession(testConn{b}, &Shaper{Profile: "bulk"}, key, false)
		ready <- result{s, err}
	}()
	client, err := NewSession(testConn{a}, &Shaper{Profile: "bulk"}, key, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	server := <-ready
	if server.err != nil {
		t.Fatal(server.err)
	}
	t.Cleanup(server.s.Close)
	return client, server.s
}

func TestSessionConcurrentStreams(t *testing.T) {
	client, server := muxPair(t)
	const streams, frames, size = 12, 300, 311 // cross the 64 KiB credit threshold
	start := make(chan struct{})
	results := make(chan error, 2*streams)
	for i := 0; i < streams; i++ {
		src, err := client.OpenStream([]byte("local"))
		if err != nil {
			t.Fatal(err)
		}
		dst, err := server.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		want := make([]byte, frames*size)
		for j := range want {
			want[j] = byte(i*17 + j*31)
		}
		go func() {
			<-start
			tmp := make([]byte, size)
			for j := 0; j < len(want); j += size {
				copy(tmp, want[j:j+size])
				if _, err := src.Write(tmp); err != nil {
					results <- err
					return
				}
				clear(tmp) // the writer cannot retain the caller's buffer
			}
			results <- nil
		}()
		go func() {
			got := make([]byte, len(want))
			_, err := io.ReadFull(dst, got)
			if err == nil && !bytes.Equal(got, want) {
				err = fmt.Errorf("stream %d: payload mismatch", i)
			}
			results <- err
		}()
	}
	close(start)
	deadline := time.After(10 * time.Second)
	for i := 0; i < cap(results); i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("I/O: %v (client=%v, server=%v)", err, client.Err(), server.Err())
			}
		case <-deadline:
			t.Fatalf("stalled: client=%v server=%v", client.Err(), server.Err())
		}
	}
}

func TestSessionConcurrentBudget(t *testing.T) {
	c, _ := muxPair(t)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			c.SetBudget(1 << 30)
		}
	}()
	for i := 0; i < 500; i++ {
		if err := c.Ping(); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}

// No writer is needed when checking the internal stream/queue boundary.
func muxFixture(t *testing.T) *Session {
	t.Helper()
	enc, err := newCodec(make([]byte, 32), make([]byte, 32), true)
	if err != nil {
		t.Fatal(err)
	}
	s := newSessionCore(&fakeLane{}, enc, &Shaper{})
	t.Cleanup(s.Close)
	return s
}

func TestStreamWriteAfterPeerClose(t *testing.T) {
	for _, packet := range []bool{false, true} {
		for _, credit := range []int32{0, initWindow} {
			t.Run(fmt.Sprintf("packet=%v/credit=%d", packet, credit), func(t *testing.T) {
				s := muxFixture(t)
				st := newStream(s, 1, nil)
				st.dgram = packet
				st.win = credit
				defer st.Close()
				st.deliver(0, []byte("tail"))
				result := make(chan error, 1)
				if credit != 0 {
					st.remoteClose()
				}
				go func() {
					if packet {
						result <- st.WritePacket([]byte("x"))
						return
					}
					_, err := st.Write([]byte("x"))
					result <- err
				}()
				if credit == 0 {
					st.remoteClose()
				}
				select {
				case err := <-result:
					if !errors.Is(err, io.ErrClosedPipe) {
						t.Fatalf("write returned %v", err)
					}
				case <-time.After(time.Second):
					t.Fatal("write blocked after peer close")
				}
				var tail []byte
				var err error
				if packet {
					tail, err = st.ReadPacket()
				} else {
					tail, err = io.ReadAll(st)
				}
				if err != nil || string(tail) != "tail" {
					t.Fatalf("buffered tail %q, err=%v", tail, err)
				}
			})
		}
	}
}

func TestSessionCloseReleasesPaths(t *testing.T) {
	s := muxFixture(t)
	for i := 0; i < 2; i++ {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		s.addPath(testConn{a}, nil)
		s.Close() // second attachment races in after shutdown
		b.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("path %d: want EOF, got %v", i, err)
		}
	}
	if n := len(s.snapshot()); n != 0 {
		t.Fatalf("%d paths retained", n)
	}
}

func TestSessionStreamIDWrap(t *testing.T) {
	s := muxFixture(t)
	first, err := s.OpenStream(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.nextID = 65535
	for _, want := range []uint16{65535, 3} {
		st, err := s.OpenStream(nil)
		if err != nil || st.ID() != want || s.streams[first.ID()] != first {
			t.Fatalf("expected free ID %d without replacing stream 1, err=%v", want, err)
		}
	}
}

func TestStreamReassemblyWrap(t *testing.T) {
	st := newStream(muxFixture(t), 1, nil)
	st.recvSeq = ^uint32(0) - 1
	for _, f := range []struct {
		seq   uint32
		value string
	}{
		{0, "c"}, {0, "duplicate"}, {1, "d"}, {^uint32(0), "b"}, {^uint32(0) - 1, "a"}, {^uint32(0), "stale"},
	} {
		st.deliver(f.seq, []byte(f.value))
	}
	if st.buf.String() != "abcd" || st.recvSeq != 2 || len(st.rbuf) != 0 {
		t.Fatalf("got %q recv=%d queued=%d", st.buf.String(), st.recvSeq, len(st.rbuf))
	}
}

func TestStreamReassemblyDuplicateAtLimit(t *testing.T) {
	st := newStream(muxFixture(t), 1, nil)
	st.deliver(1, make([]byte, maxBuffer))
	st.deliver(1, []byte("redundant"))
	if st.closed {
		t.Fatal("duplicate counted against receive cap")
	}
	st.deliver(0, []byte("overflow"))
	if !st.closed {
		t.Fatal("expected cap to count out-of-order bytes")
	}
}

func BenchmarkStreamReassembly(b *testing.B) {
	for _, n := range []int{64, 1024, 4096} {
		for _, gap := range []bool{false, true} {
			b.Run(fmt.Sprintf("frames=%d/gap=%t", n, gap), func(b *testing.B) {
				const size = 1024
				p := make([]byte, size)
				b.ReportAllocs()
				b.SetBytes(int64(n * size))
				for b.Loop() {
					st := newStream(nil, 1, nil)
					if !gap {
						st.deliver(0, p)
					}
					for i := 1; i < n; i++ {
						st.deliver(uint32(i), p)
					}
					if gap {
						st.deliver(0, p)
					}
					if st.buf.Len() != n*size || len(st.rbuf) != 0 {
						b.Fatal("incomplete reassembly")
					}
				}
			})
		}
	}
}
