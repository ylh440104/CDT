package cdt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestOwnedCreditPreservesWireAndShutdown(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
	st := newStream(s, 27, nil)
	for _, n := range []uint32{65536, 262144, 262145} {
		scratch := [15]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		var data [4]byte
		binary.BigEndian.PutUint32(data[:], n)
		want := encodeFrame(frame{typ: tWin, sid: st.id, pay: data[:]})
		if err := s.enqueueOwnedCredit(st, n); err != nil {
			t.Fatal(err)
		}
		o := <-s.sendCh
		if o.stream != st || o.flushed != nil || o.tlsRecord != nil {
			t.Fatal("queue metadata changed")
		}
		o.materializeOwnedCredit(&scratch)
		if !bytes.Equal(o.plain, want) {
			t.Fatalf("got %x want %x", o.plain, want)
		}
	}
	close(st.done)
	if err := s.enqueueOwnedCredit(st, 65536); !errors.Is(err, io.ErrClosedPipe) || len(s.sendCh) != 0 {
		t.Fatal("closed stream accepted credit")
	}
}

func BenchmarkOwnedCreditQueue(b *testing.B) {
	for _, legacy := range []bool{true, false} {
		name := "deferred"
		if legacy {
			name = "immediate"
		}
		b.Run(name, func(b *testing.B) {
			s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
			st := newStream(s, 1, nil)
			var scratch [15]byte
			var data [4]byte
			binary.BigEndian.PutUint32(data[:], 262144)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if legacy {
					_ = s.enqueue(frame{typ: tWin, sid: st.id, pay: data[:]}, st)
				} else {
					_ = s.enqueueOwnedCredit(st, 262144)
				}
				o := <-s.sendCh
				o.materializeOwnedCredit(&scratch)
				if o.plain[0] != tWin {
					b.Fatal("not a window frame")
				}
			}
		})
	}
}
