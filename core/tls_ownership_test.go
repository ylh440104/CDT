package cdt

import (
	"bytes"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSApplicationAEADs(t *testing.T) {
	c2s := bytes.Repeat([]byte{1}, 32)
	s2c := bytes.Repeat([]byte{2}, 32)
	for _, proto := range TLSStreamALPNs() {
		t.Run(proto, func(t *testing.T) {
			client, err := tlsStreamCodec(c2s, s2c, true, proto)
			if err != nil {
				t.Fatal(err)
			}
			server, err := tlsStreamCodec(c2s, s2c, false, proto)
			if err != nil {
				t.Fatal(err)
			}
			for i, n := range []int{0, 1, 8192, 16384, 32768, 65501, 65536} {
				rec := takeTLSReceiveRecord(tlsWireHeader + tlsSendHeader + n + sealedOverhead)
				plain := rec.buf[tlsWireHeader : len(rec.buf)-sealedOverhead]
				plain[0] = tData
				setEncodedSeq(plain, uint32(i))
				copy(plain[tlsSendHeader:], bytes.Repeat([]byte{byte(i)}, n))
				want := bytes.Clone(plain)
				frame := outFrame{plain: plain, tlsRecord: rec}
				msg := frame.sealOwnedTLS(client)
				if &msg[0] != &rec.buf[0] {
					t.Fatal("unexpected frame allocation")
				}
				got, err := server.open(msg[tlsWireHeader:])
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("in-place %d: %v", n, err)
				}
				rec.release()
				reverse, err := client.open(server.seal(want))
				if err != nil || !bytes.Equal(reverse, want) {
					t.Fatalf("reverse %d: %v", n, err)
				}
			}
		})
	}
	if _, err := tlsStreamCodec(c2s, s2c, true, ""); err == nil {
		t.Fatal("empty ALPN accepted")
	}
}

func TestTLSReceiveMixedFragmentsFullWindow(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
	st := newStream(s, 1, nil)
	defer st.Close()
	var want bytes.Buffer
	// A destination that pauses for one legal credit window may receive
	// alternating incomplete slabs and variable-sized data frames.
	sizes := []int{1, 16500, 3, 8260, 7, 32900}
	for i := 0; want.Len() < initWindow; i++ {
		n := min(sizes[i%len(sizes)], initWindow-want.Len())
		r := takeTLSReceiveRecord(tlsSendHeader + n + sealedOverhead)
		r.r = tlsSendHeader
		r.w = r.r + n
		pay := r.buf[r.r:r.w]
		for j := range pay {
			pay[j] = byte(i + j)
		}
		want.Write(pay)
		if !st.deliverTLSRecord(frame{typ: tData, sid: 1, seq: uint32(i), pay: pay}, r) {
			r.release()
		}
		if st.closed || st.tlsRx.bytes != want.Len() || st.tlsRx.cap > maxBuffer+maxReusableRecord {
			t.Fatalf("fragment %d: bytes=%d allocated=%d closed=%v", i, st.tlsRx.bytes, st.tlsRx.cap, st.closed)
		}
	}
	st.receiveWriteEOF(st.recvSeq, nil)
	var got bytes.Buffer
	n, err := st.CopyTo(&got)
	if err != nil || int(n) != want.Len() || !bytes.Equal(got.Bytes(), want.Bytes()) || st.tlsRx.cap != 0 {
		t.Fatalf("drain %d: %v", n, err)
	}
}

func TestTLSRecordPoolClearsReaderScratch(t *testing.T) {
	r := takeTLSReceiveRecord(65536)
	for i := range r.buf {
		r.buf[i] = 0x5a
	}
	r.clearTo = len(r.buf)
	r.buf = r.buf[:8]
	// Hold a private non-pooled slice so no reader can reuse it.
	r.buf = r.buf[:8:r.clearTo]
	full := r.buf[:r.clearTo]
	r.release()
	if !bytes.Equal(full, make([]byte, len(full))) {
		t.Fatal("reader scratch retained")
	}
}

func TestTLSIdleProgressAndStop(t *testing.T) {
	fired := make(chan struct{}, 1)
	w := newTLSReadIdle(80*time.Millisecond, func() { fired <- struct{}{} })
	defer w.stop()
	for i := 0; i < 10; i++ {
		time.Sleep(12 * time.Millisecond)
		w.progress()
	}
	select {
	case <-fired:
		t.Fatal("active carrier expired")
	default:
	}
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("idle carrier not expired")
	}
	var calls atomic.Int32
	stopped := newTLSReadIdle(20*time.Millisecond, func() { calls.Add(1) })
	stopped.stop()
	time.Sleep(40 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("stopped timer fired")
	}
}

type tlsShortWriter struct{}

func (tlsShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestTLSNoWindowRefundOnShortWrite(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
	st := newStream(s, 1, nil)
	defer st.Close()
	st.used = 4*creditStep - 1
	st.tlsRx.pack([]byte("unfinished delivery"))
	if _, err := st.CopyTo(tlsShortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	if len(s.sendCh) != 0 || st.tlsRx.cap != 0 {
		t.Fatal("credit or lease retained after short write")
	}
}

func TestTLSKeepaliveSingleReply(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
	s.handle(frame{typ: tPing})
	select {
	case o := <-s.sendCh:
		pong, err := decodeFrame(o.plain)
		if err != nil || pong.typ != tPing || !bytes.Equal(pong.pay, []byte{1}) {
			t.Fatalf("bad reply: %v %v", pong, err)
		}
		s.handle(pong)
	default:
		t.Fatal("no response to authenticated keepalive")
	}
	if len(s.sendCh) != 0 {
		t.Fatal("response triggered feedback")
	}
	other := newSessionCore(nil, nil, &Shaper{})
	other.handle(frame{typ: tPing})
	if len(other.sendCh) != 0 {
		t.Fatal("changed legacy ping semantics")
	}
}
