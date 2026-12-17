package cdt

import (
	"encoding/binary"
	"io"
)

func (s *Session) enqueueOwnedCredit(st *Stream, n uint32) error {
	if n == 0 {
		return nil
	}
	select {
	case <-st.done:
		return io.ErrClosedPipe
	case <-s.closed:
		return io.ErrClosedPipe
	default:
	}
	select {
	case s.sendCh <- outFrame{stream: st, ownedCredit: n}:
		return nil
	case <-st.done:
		return io.ErrClosedPipe
	case <-s.closed:
		return io.ErrClosedPipe
	}
}

func (o *outFrame) materializeOwnedCredit(scratch *[15]byte) {
	if o.ownedCredit == 0 {
		return
	}
	b := scratch[:]
	b[0] = tWin
	binary.BigEndian.PutUint16(b[1:], o.stream.id)
	setEncodedSeq(b, 0)
	binary.BigEndian.PutUint32(b[7:], 4)
	binary.BigEndian.PutUint32(b[11:], o.ownedCredit)
	o.plain = b
}
