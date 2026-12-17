package cdt

import (
	"encoding/binary"
	"io"
)

const (
	tlsSendHeader = 11
	tlsWireHeader = 8
	// Bound outstanding data from an individual stream under a shared
	// transport FIFO, while allowing enough bandwidth over a local carrier.
	tlsQueuedPerStream = 8
)

// CopyFrom reads into a privately owned outbound frame on this TLS byte
// stream. The writer only encrypts these records in dequeue order. No borrowed
// plaintext survives the call that originally provided it.
func (st *Stream) CopyFrom(src io.Reader) (int64, error) {
	if st.tlsRx == nil {
		return io.Copy(st, src)
	}
	var copied int64
	// Include all wire overhead inside 64 KiB, avoiding an extra tiny TLS
	// record when the socket produces a full read.
	chunk := st.s.sha.FrameChunk() - tlsWireHeader - tlsSendHeader - sealedOverhead
	for {
		select {
		case st.tlsTx <- struct{}{}:
		case <-st.done:
			return copied, io.ErrClosedPipe
		case <-st.s.closed:
			return copied, io.ErrClosedPipe
		}
		rec := takeTLSReceiveRecord(tlsWireHeader + tlsSendHeader + chunk + sealedOverhead)
		rec.clearTo = len(rec.buf)
		n, rerr := src.Read(rec.buf[tlsWireHeader+tlsSendHeader : tlsWireHeader+tlsSendHeader+chunk : tlsWireHeader+tlsSendHeader+chunk])
		if n == 0 {
			rec.release()
			<-st.tlsTx
		} else if n > 0 && n <= chunk {
			if st.s.tr != nil {
				st.s.tr.addIn(n)
			}
			if err := st.queueTLSData(rec, n); err != nil {
				rec.release()
				<-st.tlsTx
				return copied, err
			}
			copied += int64(n)
		} else {
			rec.release()
			<-st.tlsTx
			return copied, io.ErrShortBuffer
		}
		if rerr == io.EOF {
			return copied, nil
		}
		if rerr != nil {
			return copied, rerr
		}
	}
}

func (st *Stream) queueTLSData(rec *tlsReceiveRecord, n int) error {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	slow, err := st.reserve(n, false)
	if err != nil {
		return err
	}
	if slow {
		st.s.sha.jitter()
	}
	rec.buf = rec.buf[:tlsWireHeader+tlsSendHeader+n+sealedOverhead]
	plain := rec.buf[tlsWireHeader : len(rec.buf)-sealedOverhead]
	plain[0] = tData
	binary.BigEndian.PutUint16(plain[1:], st.id)
	setEncodedSeq(plain, 0)
	binary.BigEndian.PutUint32(plain[7:], uint32(n))
	s := st.s
	s.tlsSendMu.RLock()
	defer s.tlsSendMu.RUnlock()
	select {
	case <-st.done:
		return io.ErrClosedPipe
	case <-s.closed:
		return io.ErrClosedPipe
	default:
	}
	select {
	case s.sendCh <- outFrame{plain: plain, stream: st, tlsRecord: rec}:
		return nil
	case <-st.done:
		return io.ErrClosedPipe
	case <-s.closed:
		return io.ErrClosedPipe
	}
}

func (o outFrame) releaseTLSData() {
	if o.tlsRecord != nil {
		o.tlsRecord.release()
		<-o.stream.tlsTx
	}
}

func (s *Session) drainTLSData() {
	// Closed producers wake, release their read lock and no longer enqueue.
	s.tlsSendMu.Lock()
	defer s.tlsSendMu.Unlock()
	for {
		select {
		case o := <-s.sendCh:
			o.releaseTLSData()
		default:
			return
		}
	}
}

// The owner reserved the envelope prefix and authentication tag. Both AEAD
// implementations support exact input/output overlap, so no staging array
// is needed. Keep sequence assignment and all AEAD calls on the writer.
func (o outFrame) sealOwnedTLS(enc *codec) []byte {
	prefix := o.tlsRecord.buf[:tlsWireHeader]
	binary.BigEndian.PutUint32(prefix, 0)
	binary.BigEndian.PutUint32(prefix[4:], uint32(len(o.plain)+sealedOverhead))
	return enc.sealTo(prefix, o.plain)
}
