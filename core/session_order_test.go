package cdt

import (
	"errors"
	"io"
	"testing"
	"time"
)

// A close on a fast lane must not cut off data still on a slower one.
func TestStreamCloseFence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		final  uint32
		expire bool
	}{
		{"late-tail", 3, false}, {"legacy", 0, false}, {"missing-tail", 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := muxFixture(t)
			s.handle(frame{typ: tOpen, sid: 1})
			st, err := s.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			s.handle(frame{typ: tData, sid: 1, seq: 0, pay: []byte("a")})
			s.handle(frame{typ: tClose, sid: 1, seq: tc.final})
			if _, err := st.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write: %v", err)
			}
			want := "a"
			var wantErr error
			switch {
			case tc.expire:
				st.expireClose() // invoke the exact timer callback without a 15s sleep
				wantErr = io.ErrUnexpectedEOF
			case tc.final != 0:
				s.handle(frame{typ: tData, sid: 1, seq: 2, pay: []byte("c")})
				s.handle(frame{typ: tData, sid: 1, seq: 1, pay: []byte("b")})
				want = "abc"
			}
			got, err := io.ReadAll(st)
			if string(got) != want || !errors.Is(err, wantErr) {
				t.Fatalf("read %q, %v; want %q, %v", got, err, want, wantErr)
			}
			if s.streams[1] != nil || st.finTimer != nil || st.reorderBytes != 0 {
				t.Fatal("stream retained after close")
			}
		})
	}
}

func TestStreamInitialLane(t *testing.T) {
	s := muxFixture(t)
	s.paths = []*sessionPath{newPath(&fakeLane{}, nil), newPath(&fakeLane{}, nil)}
	s.rebuildSnapLocked()
	st, err := s.OpenStream(nil)
	if err != nil {
		t.Fatal(err)
	}
	first := s.prepare(<-s.sendCh)
	for i := 0; i < 4; i++ {
		if _, err := st.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if s.prepare(<-s.sendCh) != first {
			t.Fatal("data can overtake OPEN")
		}
	}
	st.addWin(4)
	changed := false
	for i := 0; i < 4; i++ {
		if _, err := st.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if s.prepare(<-s.sendCh) != first {
			changed = true
		}
	}
	if !changed {
		t.Fatal("stream stayed pinned after peer credit")
	}
	st.Close()
	closeRecord := <-s.sendCh
	s.prepare(closeRecord)
	f, err := decodeFrame(closeRecord.plain)
	if err != nil || f.typ != tClose || f.seq != 8 {
		t.Fatalf("close: %+v %v", f, err)
	}
}

func TestStreamBlockedEnqueueAfterClose(t *testing.T) {
	s := muxFixture(t)
	st, err := s.OpenStream(nil)
	if err != nil {
		t.Fatal(err)
	}
	for len(s.sendCh) < cap(s.sendCh) {
		if err := s.Ping(); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { _, err := st.Write([]byte("pending")); done <- err }()
	s.handle(frame{typ: tClose, sid: st.ID()})
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("write: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked send outlived stream")
	}
}

func TestStreamQueueBounds(t *testing.T) {
	s := muxFixture(t)
	st := newStream(s, 1, nil)
	for i := 1; i <= maxReorderFrames; i++ {
		st.deliver(uint32(i), []byte("x"))
	}
	if st.closed || st.reorderBytes != maxReorderFrames {
		t.Fatal("premature close")
	}
	st.deliver(maxReorderFrames+1, []byte("x"))
	if !st.closed || st.reorderBytes != 0 {
		t.Fatal("reorder cap not enforced")
	}
	d := newStream(s, 3, []byte("udp://local"))
	if err := d.WritePacket(make([]byte, maxChunk+1)); err == nil {
		t.Fatal("oversized datagram")
	}
	for i := 0; i < maxQueuedPackets; i++ {
		d.deliver(uint32(i), []byte("x"))
	}
	if d.closed || d.packetBytes != maxQueuedPackets {
		t.Fatal("premature datagram close")
	}
	if _, err := d.ReadPacket(); err != nil || d.packetBytes != maxQueuedPackets-1 {
		t.Fatal("datagram accounting")
	}
	d.deliver(maxQueuedPackets, []byte("y"))
	d.deliver(maxQueuedPackets+1, []byte("z"))
	if !d.closed {
		t.Fatal("packet cap not enforced")
	}
}

func TestSessionPacingCancellation(t *testing.T) {
	sh := &Shaper{Rate: 1}
	stop := make(chan struct{})
	close(stop)
	if sh.wait(100, stop) {
		t.Fatal("ignored cancellation")
	}
}
