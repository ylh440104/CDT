package cdt

import (
	"errors"
	"io"
	"time"
)

func (st *Stream) supportsHalfClose() bool {
	_, ok := st.s.conn.(tlsStream)
	return ok && !st.dgram
}

func (st *Stream) HalfCloseDone() <-chan struct{} {
	if st.supportsHalfClose() {
		return st.done
	}
	return nil
}

func (st *Stream) CloseWrite() error {
	return st.closeWrite(false)
}

func (st *Stream) CloseWriteAndWait() error {
	return st.closeWrite(true)
}

func (st *Stream) closeWrite(wait bool) error {
	if !st.supportsHalfClose() {
		return errors.New("cdt: directional FIN not supported")
	}
	st.mu.Lock()
	if done := st.finDone; done != nil {
		st.mu.Unlock()
		<-done
		return st.finErr
	}
	st.finDone = make(chan struct{})
	var payload []byte
	var ack <-chan struct{}
	if wait {
		st.finAck = make(chan struct{})
		ack = st.finAck
		payload = []byte{1}
	}
	st.writeEOF = true
	st.cond.Broadcast()
	st.mu.Unlock()

	st.writeMu.Lock()
	flushed := make(chan struct{})
	err := st.s.enqueueFlushed(frame{typ: tFin, sid: st.id, pay: payload}, st, flushed)
	st.writeMu.Unlock()
	if err == nil {
		select {
		case <-flushed:
		case <-st.done:
			err = io.ErrClosedPipe
		case <-st.s.closed:
			err = io.ErrClosedPipe
		}

		select {
		case <-flushed:
			err = nil
		default:
		}
	}
	if err == nil && ack != nil {
		err = st.waitWriteEOFAck(ack, finGrace)
		select {
		case <-ack:
			err = nil
		default:
		}
	}
	st.finErr = err
	close(st.finDone)
	return err
}

func (st *Stream) waitWriteEOFAck(ack <-chan struct{}, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ack:
		return nil
	case <-st.done:
		return io.ErrClosedPipe
	case <-st.s.closed:
		return io.ErrClosedPipe
	case <-timer.C:
		return errors.New("cdt: timed out waiting for FIN receipt")
	}
}

func (st *Stream) receiveWriteEOF(final uint32, payload []byte) {
	st.mu.Lock()
	if st.eof || st.closed {
		st.mu.Unlock()
		return
	}
	wantsAck := len(payload) == 1 && payload[0] == 1
	if (!wantsAck && len(payload) != 0) || final != st.recvSeq {
		st.mu.Unlock()
		st.Close()
		return
	}
	if wantsAck {

		st.mu.Unlock()
		if err := st.s.enqueue(frame{typ: tFinAck, sid: st.id, seq: final}, st); err != nil {
			return
		}
		st.mu.Lock()
	}
	st.peerEOF = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) receiveWriteEOFAck(final uint32, payload []byte) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.finAck != nil && len(payload) == 0 && final == st.finSeq.Load() {
		close(st.finAck)
		st.finAck = nil
	}
}
