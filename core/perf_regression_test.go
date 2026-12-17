package cdt

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestEnvelopeSealingKeepsWireFormat(t *testing.T) {
	key := make([]byte, 32)
	profile := &Shaper{Profile: "throughput"}
	sender, _ := newCodec(key, key, true)
	legacy, _ := newCodec(key, key, true)
	receiver, _ := newCodec(key, key, false)
	buf := make([]byte, 0, 128<<10)
	for _, n := range []int{0, 1024, 64 << 10, 17} {
		p := encodeFrame(frame{typ: tData, sid: 3, pay: make([]byte, n)})
		got, err := profile.sealEnvelope(buf, sender, p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, profile.Wrap(legacy.seal(p))) {
			t.Fatalf("record changed at size %d", n)
		}
		body, err := profile.Unwrap(got)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := receiver.openTo(body[:0], body)
		if err != nil || !bytes.Equal(p, plain) {
			t.Fatalf("in-place decode size %d: %v", n, err)
		}
		if cap(got) != cap(buf) {
			t.Fatal("lost the supplied reusable buffer")
		}
		buf = got
	}
	var none *Shaper
	sender, _ = newCodec(key, key, true)
	if record, err := none.sealEnvelope(nil, sender, nil); err != nil || len(record) != 8+sealedOverhead {
		t.Fatalf("nil shaper must still write an envelope, len=%d err=%v", len(record), err)
	}
}

type writeObserved struct {
	net.Conn
	enter chan struct{}
}

func (c writeObserved) Write(p []byte) (int, error) {
	close(c.enter)
	return c.Conn.Write(p)
}

func TestH2CloseIsNotBlockedByWriter(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	enter := make(chan struct{})
	h := &h2Conn{c: writeObserved{local, enter}, sendWin: 10, streamID: 1}
	done := make(chan error, 1)
	go func() { _, err := h.Write([]byte("x")); done <- err }()
	select {
	case <-enter:
	case <-time.After(time.Second):
		t.Fatal("writer did not reach carrier")
	}
	closed := make(chan error, 1)
	go func() { closed <- h.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited behind a stalled Write")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled Write unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("Write survived Close")
	}
}

func TestH2CreditNotification(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	h := &h2Conn{c: a, br: bufio.NewReader(a), streamID: 1}
	errs := make(chan error, 1)
	go func() { errs <- h.reserveSend(4) }()
	until := time.Now().Add(time.Second)
	for {
		h.mu.Lock()
		waiting := h.winReady != nil
		h.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(until) {
			t.Fatal("writer did not wait for credit")
		}
		time.Sleep(time.Millisecond)
	}
	go func() {
		peer := &h2Conn{c: b}
		peer.writeFrame(h2WindowUpdate, 0, 1, u32(4))
		peer.writeFrame(h2Data, 0, 1, []byte("z"))
	}()
	var data [1]byte
	a.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := h.Read(data[:]); err != nil || n != 1 || data[0] != 'z' {
		t.Fatalf("read: %d %v", n, err)
	}
	select {
	case err := <-errs:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("window update did not release writer")
	}
	h.Close()
	if err := h.reserveSend(1); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("reservation after close: %v", err)
	}
}

func TestSessionReceiveScratchKeepsOpenPayload(t *testing.T) {
	client, server := muxPair(t)
	out, err := client.OpenStream([]byte("keep me"))
	if err != nil {
		t.Fatal(err)
	}
	in, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("overwrite"), 800)
	if _, err := out.Write(data); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	if _, err := io.ReadFull(in, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read: %v", err)
	}
	if string(in.Open()) != "keep me" {
		t.Fatalf("open metadata aliased read buffer: %q", in.Open())
	}
}

type frameBenchmarkConn struct {
	bytes.Reader
}

func (*frameBenchmarkConn) Write([]byte) (int, error)       { panic("unused") }
func (*frameBenchmarkConn) Close() error                    { return nil }
func (*frameBenchmarkConn) SetReadDeadline(time.Time) error { return nil }
func (*frameBenchmarkConn) Ping() error                     { return nil }

func BenchmarkFrameReadScratch(b *testing.B) {
	for _, reuse := range []bool{false, true} {
		name := "allocate"
		if reuse {
			name = "reuse"
		}
		b.Run(name, func(b *testing.B) {
			const size = 32 << 10
			key := make([]byte, 32)
			sender, _ := newCodec(key, key, true)
			recv, _ := newCodec(key, key, false)
			plain := encodeFrame(frame{typ: tData, sid: 1, pay: make([]byte, size)})
			sh := &Shaper{Profile: "throughput"}
			var wire, buf []byte
			conn := &frameBenchmarkConn{}
			var scratch *[]byte
			if reuse {
				scratch = &buf
			}
			b.ReportAllocs()
			b.SetBytes(size)
			for b.Loop() {
				var err error
				wire, err = sh.sealEnvelope(wire, sender, plain)
				if err != nil {
					b.Fatal(err)
				}
				conn.Reset(wire)
				f, err := readFrameScratch(conn, recv, scratch)
				if err != nil || len(f.pay) != size {
					b.Fatalf("read %d bytes: %v", len(f.pay), err)
				}
			}
		})
	}
}
