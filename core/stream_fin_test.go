package cdt

import (
	"errors"
	"io"
	"testing"
	"time"
)

func checkFINResult(t *testing.T, result <-chan error, want error) {
	t.Helper()
	select {
	case err := <-result:
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked")
	}
}

func TestTLSStreamFINFlushAndDirections(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{})
	st := newStream(s, 1, nil)
	s.streams[st.id] = st

	st.deliver(0, []byte("peer reply"))
	st.receiveWriteEOF(1, nil)
	b, err := io.ReadAll(st)
	if err != nil || string(b) != "peer reply" {
		t.Fatalf("incoming: %q, %v", b, err)
	}
	if n, err := st.Write([]byte("our reply")); n != 9 || err != nil {
		t.Fatalf("write after peer FIN: %d, %v", n, err)
	}
	item := <-s.sendCh
	if item.plain[0] != tData {
		t.Fatal("data not queued")
	}

	st.win = 0
	writeResult := make(chan error, 1)
	go func() { _, err := st.Write([]byte("blocked")); writeResult <- err }()
	closeResult := make(chan error, 2)
	go func() { closeResult <- st.CloseWrite() }()
	go func() { closeResult <- st.CloseWrite() }()
	checkFINResult(t, writeResult, io.ErrClosedPipe)
	select {
	case item = <-s.sendCh:
	case <-time.After(time.Second):
		t.Fatal("no FIN")
	}
	if item.plain[0] != tFin || item.flushed == nil {
		t.Fatal("FIN not queued")
	}
	select {
	case <-closeResult:
		t.Fatal("CloseWrite returned before FIN flush")
	default:
	}
	close(item.flushed)
	checkFINResult(t, closeResult, nil)
	checkFINResult(t, closeResult, nil)
}

func TestTLSStreamFINRejectsMisordered(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{})
	st := newStream(s, 1, nil)
	s.streams[st.id] = st
	st.receiveWriteEOF(1, nil)
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("unexpected read error: %v", err)
	}
	if udp := newStream(s, 3, []byte("udp://127.0.0.1:1234")); udp.HalfCloseDone() != nil {
		t.Fatal("datagram unexpectedly enables FIN")
	}
}

func TestTLSStreamFINAbortWakesPendingFlush(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{})
	st := newStream(s, 1, nil)
	s.streams[st.id] = st
	result := make(chan error, 1)
	go func() { result <- st.CloseWrite() }()
	select {
	case <-s.sendCh:
	case <-time.After(time.Second):
		t.Fatal("no FIN")
	}
	st.receiveClose(0)
	checkFINResult(t, result, io.ErrClosedPipe)
}

func TestTLSStreamFINReceipt(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{})
	st := newStream(s, 1, nil)
	s.streams[st.id] = st
	result := make(chan error, 1)
	go func() { result <- st.CloseWriteAndWait() }()
	select {
	case item := <-s.sendCh:
		if len(item.plain) != 12 || item.plain[11] != 1 {
			t.Fatal("missing receipt request")
		}
		close(item.flushed)
	case <-time.After(time.Second):
		t.Fatal("no FIN")
	}
	st.receiveWriteEOFAck(1, nil)
	select {
	case <-result:
		t.Fatal("wrong sequence acknowledged FIN")
	default:
	}
	st.receiveWriteEOFAck(0, nil)
	checkFINResult(t, result, nil)
	if err := st.waitWriteEOFAck(make(chan struct{}), time.Millisecond); err == nil {
		t.Fatal("receipt timeout not enforced")
	}
}
