package cdt

import (
	"encoding/binary"
	"io"
	"sync"
)

// This receive queue is only used on the ordered, owned TLS throughput path.
// It transfers a decrypted record instead of copying it into a second
// contiguous buffer. Small records aggregate in 8 KiB slabs, so metadata
// stays bounded even when an authenticated peer writes tiny fragments.
type tlsReceiveRecord struct {
	buf       []byte
	r, w      int
	next      *tlsReceiveRecord
	smallSlab bool
	clearTo   int // bytes made available to a source Reader, including scratch
}

type tlsReceiveQueue struct {
	head, tail *tlsReceiveRecord
	bytes, cap int
}

const tlsSlabSize = 8 << 10

var tlsReceivePools = [...]struct {
	size int
	pool sync.Pool
}{
	{size: tlsSlabSize},
	{size: (16 << 10) + 128},
	{size: (32 << 10) + 128},
	{size: (64 << 10) + 128},
	{size: maxReusableRecord},
}

func takeTLSReceiveRecord(n int) *tlsReceiveRecord {
	for i := range tlsReceivePools {
		p := &tlsReceivePools[i]
		if n <= p.size {
			if raw := p.pool.Get(); raw != nil {
				r := raw.(*tlsReceiveRecord)
				r.buf = r.buf[:n]
				return r
			}
			return &tlsReceiveRecord{buf: make([]byte, n, p.size)}
		}
	}
	return &tlsReceiveRecord{buf: make([]byte, n)}
}

func (r *tlsReceiveRecord) release() {
	clear(r.buf[:max(len(r.buf), r.clearTo)])
	r.clearTo = 0
	r.buf = r.buf[:0]
	r.r, r.w, r.next, r.smallSlab = 0, 0, nil, false
	for i := range tlsReceivePools {
		p := &tlsReceivePools[i]
		if cap(r.buf) == p.size {
			p.pool.Put(r)
			return
		}
	}
}

func (q *tlsReceiveQueue) append(r *tlsReceiveRecord) {
	if q.tail == nil {
		q.head = r
	} else {
		q.tail.next = r
	}
	q.tail = r
	q.cap += cap(r.buf)
	q.bytes += r.w - r.r
}

func (q *tlsReceiveQueue) pop() *tlsReceiveRecord {
	r := q.head
	if r != nil {
		q.head = r.next
		if q.head == nil {
			q.tail = nil
		}
		r.next = nil
		q.bytes -= r.w - r.r
		q.cap -= cap(r.buf)
	}
	return r
}

func (q *tlsReceiveQueue) read(p []byte) int {
	if q.head == nil {
		return 0
	}
	r := q.head
	n := copy(p, r.buf[r.r:r.w])
	r.r += n
	q.bytes -= n
	if r.r == r.w {
		q.pop().release()
	}
	return n
}

func (q *tlsReceiveQueue) drain() {
	for q.head != nil {
		q.pop().release()
	}
}

// pack coalesces short or padded payloads without retaining the envelope.
// The caller already checked the stream's byte limit.
func (q *tlsReceiveQueue) pack(b []byte) {
	for len(b) != 0 {
		tail := q.tail
		if tail == nil || !tail.smallSlab || tail.w == len(tail.buf) {
			tail = takeTLSReceiveRecord(tlsSlabSize)
			tail.smallSlab = true
			q.append(tail)
		}
		n := copy(tail.buf[tail.w:], b)
		tail.w += n
		q.bytes += n
		b = b[n:]
	}
}

// compact is a pressure-only path, not part of the normal bulk fast path.
// Release each old slab as soon as its remaining bytes have been copied.
func (q *tlsReceiveQueue) compact() {
	var dense tlsReceiveQueue
	for q.head != nil {
		r := q.pop()
		dense.pack(r.buf[r.r:r.w])
		r.release()
	}
	*q = dense
}

// readTLSRecord follows the existing authenticated frame format. Header
// parsing happens before allocation and uses the same bound as other carriers.
func readTLSRecord(c Conn, enc *codec, hdr *[8]byte) (frame, *tlsReceiveRecord, error) {
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return frame{}, nil, err
	}
	pad := binary.BigEndian.Uint32(hdr[:])
	n := binary.BigEndian.Uint32(hdr[4:])
	if n > maxEnvelope || pad > maxEnvelope-n {
		return frame{}, nil, errBadEnvelope
	}
	if n == 0 {
		return frame{}, nil, errShortFrame
	}
	r := takeTLSReceiveRecord(int(n + pad))
	if _, err := io.ReadFull(c, r.buf); err != nil {
		r.release()
		return frame{}, nil, err
	}
	plain, err := enc.openTo(r.buf[pad:pad], r.buf[pad:])
	if err != nil {
		r.release()
		return frame{}, nil, err
	}
	pipeAdd(&pipeFrame, len(plain))
	f, err := decodeFrame(plain)
	if err != nil {
		r.release()
		return frame{}, nil, err
	}
	r.r = int(pad) + tlsSendHeader
	r.w = r.r + len(f.pay)
	return f, r, nil
}

func (s *Session) handleTLSRecord(f frame, r *tlsReceiveRecord) {
	if f.typ == tData {
		s.mu.Lock()
		st := s.streams[f.sid]
		s.mu.Unlock()
		if st != nil && !st.dgram {
			if st.deliverTLSRecord(f, r) {
				return
			}
		} else if st != nil {
			st.deliver(f.seq, f.pay)
		}
	} else {
		s.handle(f)
	}
	r.release()
}

// deliverTLSRecord returns true if the stream consumed ownership of r.
func (st *Stream) deliverTLSRecord(f frame, r *tlsReceiveRecord) bool {
	if st.openPath.Load() != nil {
		st.openPath.Store(nil)
	}
	st.mu.Lock()
	if st.closed || st.eof {
		st.mu.Unlock()
		return false
	}
	if st.peerEOF || f.seq != st.recvSeq || len(f.pay) > maxBuffer-st.tlsRx.bytes {
		st.mu.Unlock()
		st.Close()
		return false
	}
	st.recvSeq++
	n := len(f.pay)
	if n == 0 {
		st.mu.Unlock()
		return false
	}
	q := st.tlsRx
	// Do not close a valid stream simply because a sequence of fragments
	// rounded up into large pool classes. If holding the entire record would
	// exceed the cap, retain the exact payload in packed slabs instead.
	retain := n >= tlsSlabSize && cap(r.buf) <= 2*n && q.cap+cap(r.buf) <= maxBuffer+maxReusableRecord
	if retain {
		q.append(r)
	} else {
		if q.cap+n+tlsSlabSize > maxBuffer+maxReusableRecord {
			q.compact()
		}
		q.pack(f.pay)
	}
	st.cond.Broadcast()
	st.mu.Unlock()
	return retain
}

// CopyTo forwards a TLS byte stream's retained payload directly to dst. Other
// transports use the normal io.Copy path; this is only called by the TLS bridge.
func (st *Stream) CopyTo(dst io.Writer) (int64, error) {
	if st.tlsRx == nil {
		return io.Copy(dst, st)
	}
	var total int64
	for {
		r, err := st.takeTLSRecord()
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
		want := r.w - r.r
		n, err := dst.Write(r.buf[r.r:r.w])
		r.release()
		if n > 0 {
			total += int64(n)
			pipeAdd(&pipeStream, n)
		}
		if err == nil && n != want {
			err = io.ErrShortWrite
		}
		if err != nil {
			return total, err
		}
		// Return window credit only after the destination accepted the bytes.
		st.mu.Lock()
		st.used += int32(n)
		credit := int32(0)
		// One credit update per 256 KiB drained leaves over 90% of the
		// initial 4 MiB window available for in-flight throughput frames.
		if st.used >= 4*creditStep {
			credit, st.used = st.used, 0
		}
		st.mu.Unlock()
		if credit > 0 {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(credit))
			st.s.enqueue(frame{typ: tWin, sid: st.id, pay: b[:]}, st)
		}
	}
}

func (st *Stream) takeTLSRecord() (*tlsReceiveRecord, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for st.tlsRx.head == nil && !st.eof && !st.closed && !st.peerEOF {
		st.cond.Wait()
	}
	if st.tlsRx.head != nil {
		return st.tlsRx.pop(), nil
	}
	if st.closed {
		return nil, io.ErrClosedPipe
	}
	if st.readErr != nil {
		return nil, st.readErr
	}
	if st.eof && !st.peerEOF {
		return nil, io.ErrUnexpectedEOF
	}
	return nil, io.EOF
}
