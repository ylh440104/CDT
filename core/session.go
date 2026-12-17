package cdt

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	initWindow = 4 * 1024 * 1024
	creditStep = 64 * 1024
	maxChunk   = 64 * 1024
	maxBuffer  = 2 * initWindow
	// Charge metadata separately: a byte cap alone doesn't bound tiny frames.
	maxReorderFrames  = 16 << 10
	maxQueuedPackets  = 1024
	aliveWindow       = 90 * time.Second
	maxReusableRecord = 128 << 10
	finGrace          = 15 * time.Second
)

// sessionPath is one underlying connection of a session. Each carries its own
// codec because every connection performs its own key exchange.
type sessionPath struct {
	conn Conn
	enc  *codec
	// stat measures how fast this carrier drains; weight is its share of the
	// next frames. Both are nil for the fallback path that has no session.
	stat   *laneStat
	weight *atomic.Int32
	// credit is used by the smooth weighted round-robin in pickPath and is
	// guarded by Session.schedMu.
	credit int32
}

type Session struct {
	// Installed before reader/writer activation by the dedicated server only.
	ownedServer   bool
	ownedChildren *sync.WaitGroup
	tr            *traceStat
	conn          Conn
	enc           *codec
	sha           *Shaper
	tlsLease      bool
	tlsSendMu     sync.RWMutex // serializes owned-queue teardown with producers
	mu            sync.Mutex
	streams       map[uint16]*Stream
	nextID        uint16
	acceptCh      chan *Stream
	closed        chan struct{}
	once          sync.Once
	dieErr        error
	bytes         int64
	birth         time.Time
	maxAge        time.Duration
	budget        atomic.Int64
	retired       bool

	// Several connections can carry one session. Sends rotate over them and
	// each connection is read by its own goroutine, so a stalled or lossy
	// connection only holds back the frames it carries.
	paths  []*sessionPath
	pathMu sync.Mutex
	// snap is a copy of paths that the scheduler reads without allocating on
	// the send path. It is rebuilt whenever the path set changes.
	snap []*sessionPath
	// schedMu guards the per-path credit used by pickPath.
	schedMu sync.Mutex
	// lastRebalance throttles the per-path weight recomputation.
	lastRebalance time.Time
	// token identifies the session when additional connections attach to it.
	token [8]byte
	// sendCh decouples writers from the read loop; see send and writeLoop.
	sendCh chan outFrame
}

func (s *Session) addPath(conn Conn, enc *codec) error {
	p := newPath(conn, enc)
	s.pathMu.Lock()
	select {
	case <-s.closed:
		s.pathMu.Unlock()
		conn.Close()
		return io.ErrClosedPipe
	default:
	}
	s.paths = append(s.paths, p)
	s.rebuildSnapLocked()
	s.pathMu.Unlock()
	go s.readPath(p)
	return nil
}

// rebuildSnapLocked refreshes the scheduler's view of the path set. The caller
// holds pathMu. Replacing the slice rather than editing it keeps readers safe,
// because a reader only ever holds an old, immutable header.
func (s *Session) rebuildSnapLocked() {
	next := make([]*sessionPath, len(s.paths))
	copy(next, s.paths)
	s.snap = next
}

// snapshot returns the current path set without allocating.
func (s *Session) snapshot() []*sessionPath {
	s.pathMu.Lock()
	local := s.snap
	s.pathMu.Unlock()
	return local
}

// newPath builds a path with its measurement and an even starting weight, so a
// fresh carrier gets a fair share until its rate has been measured.
func newPath(conn Conn, enc *codec) *sessionPath {
	w := &atomic.Int32{}
	w.Store(laneMaxWeight)
	return &sessionPath{conn: conn, enc: enc, stat: &laneStat{}, weight: w}
}

// pickPath returns the path for the next frame. With several carriers it runs a
// smooth weighted round-robin over the measured shares, so a slow or throttled
// carrier receives proportionally fewer frames instead of holding back the
// session.
func (s *Session) pickPath() *sessionPath {
	local := s.snapshot()

	switch len(local) {
	case 0:
		return &sessionPath{conn: s.conn, enc: s.enc}
	case 1:
		return local[0]
	}

	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	var best *sessionPath
	total := int32(0)
	bestCredit := int32(-1 << 30)
	for _, p := range local {
		if p.weight == nil {
			continue
		}
		w := p.weight.Load()
		total += w
		p.credit += w
		if best == nil || p.credit > bestCredit {
			best = p
			bestCredit = p.credit
		}
	}
	if best == nil {
		return local[0]
	}
	best.credit -= total
	return best
}

func NewSession(c Conn, sh *Shaper, secret []byte, client bool) (*Session, error) {
	set, err := NewSecretSet(secret)
	if err != nil {
		c.Close()
		return nil, err
	}
	return NewSessionSet(c, sh, set, client)
}

// NewSessionSet is NewSession with an explicit rotation set.
func NewSessionSet(c Conn, sh *Shaper, set *SecretSet, client bool) (*Session, error) {
	c2s, s2c, err := exchangeSet(c, set, client)
	if err != nil {
		c.Close()
		return nil, err
	}
	enc, err := newCodec(c2s, s2c, client)
	if err != nil {
		c.Close()
		return nil, err
	}
	return startSession(c, enc, sh), nil
}

func startSession(c Conn, enc *codec, sh *Shaper) *Session {
	return startSessionMode(c, enc, sh, false)
}

func startSessionMode(c Conn, enc *codec, sh *Shaper, owned bool) *Session {
	s := newSessionCore(c, enc, sh)
	s.ownedServer = owned
	s.paths = []*sessionPath{newPath(c, enc)}
	s.rebuildSnapLocked()
	first := s.paths[0]
	if owned {
		s.ownedChildren = new(sync.WaitGroup)
		s.ownedChildren.Add(2)
		go func() { defer s.ownedChildren.Done(); s.writeLoop() }()
		go func() { defer s.ownedChildren.Done(); s.readPath(first) }()
	} else {
		go s.writeLoop()
		go s.readPath(first)
	}
	return s
}

// WaitOwnedServer joins the dedicated server reader and writer after Close.
func (s *Session) WaitOwnedServer() {
	if s.ownedChildren != nil {
		s.ownedChildren.Wait()
	}
}

// NewSessionMulti is NewSessionSet for a client that intends to attach more
// connections to this session. It announces the session token as the first
// frame, which is what lets the server match later attachments. Callers that do
// not need multipath keep using NewSessionSet, whose wire format does not change.
func NewSessionMulti(c Conn, sh *Shaper, set *SecretSet) (*Session, error) {
	s, err := NewSessionSet(c, sh, set, true)
	if err != nil {
		return nil, err
	}
	tok := s.token
	if err := s.send(frame{typ: tHello, pay: tok[:]}); err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

func newSessionCore(c Conn, enc *codec, sh *Shaper) *Session {
	queuedFrames := 1024
	if sh.FrameChunk() > 16<<10 {
		// Large frames need fewer queue entries. In-flight and queue
		// memory remain bounded by both flow control and this capacity.
		queuedFrames = 256
	}
	_, ownedTransport := c.(tlsStream)
	s := &Session{
		tlsLease: ownedTransport && sh != nil && sh.Profile == "throughput",
		birth:    time.Now(),
		enc:      enc,
		conn:     c,
		sha:      sh,
		streams:  make(map[uint16]*Stream, 64),
		nextID:   1,
		acceptCh: make(chan *Stream, 64),
		closed:   make(chan struct{}),
		sendCh:   make(chan outFrame, queuedFrames),
	}
	if _, err := rand.Read(s.token[:]); err != nil {
		c.Close()
		return s
	}
	if traceOn {
		s.tr = newTraceStat()
		traceReg.Store(s, s.tr)
	}
	return s
}

// Token identifies this session so additional connections can attach to it.
func (s *Session) Token() [8]byte { return s.token }

type BondRegistry struct {
	mu sync.Mutex
	m  map[[8]byte]*Session
}

func NewBondRegistry() *BondRegistry {
	return &BondRegistry{m: make(map[[8]byte]*Session)}
}

func (r *BondRegistry) put(t [8]byte, s *Session) {
	r.mu.Lock()
	r.m[t] = s
	r.mu.Unlock()
}

func (r *BondRegistry) get(t [8]byte) *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[t]
}

func (r *BondRegistry) del(t [8]byte) {
	r.mu.Lock()
	delete(r.m, t)
	r.mu.Unlock()
}

// NewSessionBonded is the server-side constructor. It reads the first frame to
// see whether this connection wants to join an existing session (tAttach) or
// starts a new one. A peer that never sends tAttach behaves exactly as before.
// It returns a nil session when the connection was attached to another one.
func NewSessionBonded(c Conn, sh *Shaper, set *SecretSet, reg *BondRegistry) (*Session, error) {
	return newSessionBonded(c, sh, set, reg, time.Time{}, nil)
}

// A transport with an admission deadline keeps it across the authenticated
// first frame. Clear it before handing the connection to a running session.
func newSessionBonded(c Conn, sh *Shaper, set *SecretSet, reg *BondRegistry, deadline time.Time, clearDeadline func()) (*Session, error) {
	c2s, s2c, err := exchangeSet(c, set, false)
	if err != nil {
		c.Close()
		return nil, err
	}
	enc, err := newCodec(c2s, s2c, false)
	if err != nil {
		c.Close()
		return nil, err
	}
	first := newPath(c, enc)
	if deadline.IsZero() {
		deadline = time.Now().Add(aliveWindow)
	}
	c.SetReadDeadline(deadline)
	f, err := readFrameFrom(c, enc)
	if clearDeadline == nil {
		c.SetReadDeadline(time.Time{})
	} else {
		clearDeadline()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	if os.Getenv("CDT_DEBUG_BOND") != "" {
		log.Printf("cdt: bond first frame typ=%d len=%d", f.typ, len(f.pay))
	}
	if f.typ == tAttach && len(f.pay) == 8 {
		var tok [8]byte
		copy(tok[:], f.pay)
		host := reg.get(tok)
		if host == nil {
			c.Close()
			return nil, errors.New("cdt: attach to unknown session")
		}
		return nil, host.addPath(c, enc)
	}

	s := newSessionCore(c, enc, sh)
	if f.typ == tHello && len(f.pay) == 8 {
		// The client picked the token so it can attach more connections later.
		// Do not block here waiting for the next frame: the peer's next move is
		// to attach its extra lanes, and those need this accept loop to be free
		// again. Hand the connection to readPath instead.
		copy(s.token[:], f.pay)
		s.paths = []*sessionPath{first}
		s.rebuildSnapLocked()
		reg.put(s.token, s)
		go func() {
			<-s.closed
			reg.del(s.token)
		}()
		go s.writeLoop()
		go s.readPath(first)
		return s, nil
	}
	s.paths = []*sessionPath{first}
	s.rebuildSnapLocked()
	reg.put(s.token, s)
	go func() {
		<-s.closed
		reg.del(s.token)
	}()
	go s.writeLoop()
	s.handle(f)
	go s.readPath(first)
	return s, nil
}

// AddPath performs the key exchange on an extra connection and attaches it to
// this session. Frames then rotate across all attached connections.
func (s *Session) AddPath(c Conn, set *SecretSet, client bool) error {
	if _, ownedTLS := s.conn.(tlsStream); ownedTLS {
		c.Close()
		return errors.New("cdt: owned TLS does not support bonded paths")
	}
	select {
	case <-s.closed:
		c.Close()
		return io.ErrClosedPipe
	default:
	}
	c2s, s2c, err := exchangeSet(c, set, client)
	if err != nil {
		c.Close()
		return err
	}
	enc, err := newCodec(c2s, s2c, client)
	if err != nil {
		c.Close()
		return err
	}
	tok := s.token
	wire, err := s.sha.sealEnvelope(nil, enc, encodeFrame(frame{typ: tAttach, pay: tok[:]}))
	if err == nil {
		err = writeRaw(c, wire)
	}
	if err != nil {
		c.Close()
		return err
	}
	return s.addPath(c, enc)
}

func (s *Session) Closed() <-chan struct{} {
	return s.closed
}

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dieErr
}

func (s *Session) shutdown(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.dieErr = err
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint16]*Stream)
		close(s.closed)
		s.mu.Unlock()
		if s.tr != nil {
			traceReg.Delete(s)
		}
		for _, st := range streams {
			st.remoteClose()
		}
		// Detach before closing. An in-flight addPath either joins this
		// snapshot or sees closed, and dropPath cannot double-close a lane.
		s.pathMu.Lock()
		paths := s.paths
		s.paths, s.snap = nil, nil
		s.pathMu.Unlock()
		for _, p := range paths {
			p.conn.Close()
		}
		if len(paths) == 0 && s.conn != nil {
			s.conn.Close()
		}
	})
}

func (s *Session) Close() {
	s.shutdown(io.EOF)
}

// outFrame owns the encoded bytes; a caller may reuse its buffer immediately.
// Do NOT seal here. Each carrier has an implicit counter and concurrent
// producers can reach the queue in a different order from their seal calls.
type outFrame struct {
	tlsRecord *tlsReceiveRecord
	plain     []byte
	stream    *Stream
	flushed   chan struct{} // set for a write-side FIN
}

func (s *Session) send(f frame) error {
	return s.enqueue(f, nil)
}

func (s *Session) enqueue(f frame, st *Stream) error {
	return s.enqueueFlushed(f, st, nil)
}

func (s *Session) enqueueFlushed(f frame, st *Stream, flushed chan struct{}) error {
	var stop <-chan struct{}
	if st != nil && f.typ != tClose {
		stop = st.done
	}
	select {
	case <-s.closed:
		return io.ErrClosedPipe
	case <-stop:
		return io.ErrClosedPipe
	default:
	}
	select {
	case s.sendCh <- outFrame{plain: encodeFrame(f), stream: st, flushed: flushed}:
		return nil
	case <-s.closed:
		return io.ErrClosedPipe
	case <-stop:
		return io.ErrClosedPipe
	}
}

// prepare is owned exclusively by writeLoop. Return nil for a producer
// that raced a local close and enqueued after the close record.
func (s *Session) prepare(o outFrame) *sessionPath {
	if st := o.stream; st != nil {
		if st.txClosed {
			return nil
		}
		switch o.plain[0] {
		case tData:
			setEncodedSeq(o.plain, st.sendSeq)
			st.sendSeq++
		case tFin:
			setEncodedSeq(o.plain, st.sendSeq)
			st.finSeq.Store(st.sendSeq)
		case tClose:
			st.txClosed = true
			if !st.dgram {
				setEncodedSeq(o.plain, st.sendSeq)
			}
		}
		// The peer drops data for unknown IDs. Use the OPEN lane until
		// receipt of DATA or WINDOW proves it has installed this stream.
		if p := st.openPath.Load(); p != nil {
			return p
		}
	}
	if o.plain[0] == tHello {
		if paths := s.snapshot(); len(paths) > 0 {
			return paths[0]
		}
	}
	return s.pickPath()
}

// writeLoop drains the send queue. Pacing happens here rather than in the
// caller, so shaping delays never block a reader.
func (s *Session) writeLoop() {
	if s.tlsLease {
		defer s.drainTLSData()
	}
	var wire []byte
	for {
		select {
		case <-s.closed:
			return
		case o := <-s.sendCh:
			// Assign stream sequence numbers and seal in dequeue order.
			// Concurrent writes cannot leave holes by abandoning a blocked
			// enqueue, or consume a counter in a different order from the wire.
			p := s.prepare(o)
			if p == nil {
				o.releaseTLSData()
				continue
			}
			typ := o.plain[0]
			var b []byte
			var err error
			if o.tlsRecord != nil {
				b = o.sealOwnedTLS(p.enc)
			} else {
				b, err = s.sha.sealEnvelope(wire, p.enc, o.plain)
				if err != nil {
					s.shutdown(err)
					return
				}
				wire = b
			}
			if s.tr != nil {
				s.tr.add(int(typ), len(b))
			}
			if !s.sha.wait(len(b), s.closed) {
				o.releaseTLSData()
				return
			}
			var start time.Time
			if !s.tlsLease {
				start = time.Now()
			}
			err = writeRaw(p.conn, b)
			o.releaseTLSData()
			if err != nil {
				s.shutdown(err)
				return
			}
			if o.flushed != nil {
				close(o.flushed)
			}
			// Record how long the carrier took to accept the frame and, a few
			// times per second, re-divide the session's traffic according to
			// what each carrier has actually been draining.
			if !s.tlsLease {
				if p.stat != nil {
					p.stat.observe(len(b), time.Since(start))
				}
				if time.Since(s.lastRebalance) >= laneWindow {
					s.lastRebalance = time.Now()
					s.rebalance()
				}
			}
			if budget := s.budget.Load(); budget > 0 {
				s.mu.Lock()
				s.bytes += int64(len(b))
				if s.bytes >= budget {
					s.retired = true
				}
				s.mu.Unlock()
			}
		}
	}
}

func (s *Session) SetBudget(n int64) {
	s.budget.Store(n)
}

func (s *Session) SetMaxAge(d time.Duration) {
	s.mu.Lock()
	s.maxAge = d
	s.mu.Unlock()
}

func (s *Session) Retired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return true
	}
	if s.maxAge > 0 && time.Since(s.birth) > s.maxAge {
		return true
	}
	return false
}

func (s *Session) Ping() error {
	return s.send(frame{typ: tPing})
}

// readPath reads one underlying connection until it fails. A session with
// several paths runs one of these per path; a dead path simply stops feeding
// frames instead of tearing the session down.
func (s *Session) readPath(p *sessionPath) {
	first := p.conn == s.conn
	var scratch []byte
	var header [8]byte
	var watchdog *tlsReadIdle
	if s.tlsLease {
		tc := p.conn.(tlsStream)
		watchdog = newTLSReadIdle(aliveWindow, func() { tc.NetConn().Close() })
		defer watchdog.stop()
	}
	for {
		if watchdog == nil {
			p.conn.SetReadDeadline(time.Now().Add(aliveWindow))
		}
		var f frame
		var r *tlsReceiveRecord
		var err error
		if s.tlsLease {
			f, r, err = readTLSRecord(p.conn, p.enc, &header)
		} else {
			f, err = readFrameScratch(p.conn, p.enc, &scratch)
		}
		if err != nil {
			if first {
				s.shutdown(err)
			} else {
				s.dropPath(p)
			}
			return
		}
		if watchdog != nil {
			watchdog.progress()
		} else {
			p.conn.SetReadDeadline(time.Time{})
		}
		if r != nil {
			s.handleTLSRecord(f, r)
		} else {
			s.handle(f)
		}
	}
}

func (s *Session) dropPath(p *sessionPath) {
	s.pathMu.Lock()
	for i, cur := range s.paths {
		if cur == p {
			s.paths = append(s.paths[:i], s.paths[i+1:]...)
			s.rebuildSnapLocked()
			s.pathMu.Unlock()
			p.conn.Close()
			return
		}
	}
	s.pathMu.Unlock()
}

// readFrameFrom decodes one framed record from a connection using its codec.
func readFrameFrom(c Conn, enc *codec) (frame, error) {
	return readFrameScratch(c, enc, nil)
}

// The returned frame may alias scratch until the next call. Session.handle
// copies any payload it retains. Large uncommon records aren't kept as scratch.
func readFrameScratch(c Conn, enc *codec, scratch *[]byte) (frame, error) {
	var h [8]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return frame{}, err
	}
	pad := binary.BigEndian.Uint32(h[0:])
	n := binary.BigEndian.Uint32(h[4:])
	if n > maxEnvelope || pad > maxEnvelope-n {
		return frame{}, errBadEnvelope
	}
	size := int(pad + n)
	var buf []byte
	if scratch != nil && size <= maxReusableRecord {
		if cap(*scratch) < size {
			*scratch = make([]byte, min(maxReusableRecord, max(size, 2*cap(*scratch))))
		}
		buf = (*scratch)[:size]
	} else {
		buf = make([]byte, size)
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return frame{}, err
	}
	if n == 0 {
		return frame{}, errShortFrame
	}
	// Open in place: IO already gave us an owned frame buffer.
	body := buf[pad:]
	plain, err := enc.openTo(body[:0], body)
	if err != nil {
		return frame{}, err
	}
	pipeAdd(&pipeFrame, len(plain))
	return decodeFrame(plain)
}

func (s *Session) handle(f frame) {
	switch f.typ {
	case tPing:
		// The server periodically pings even if no application data flows.
		// Reply on an owned TLS connection so its read-idle deadline also
		// sees progress. A marked reply is never answered again.
		if _, owned := s.conn.(tlsStream); owned && len(f.pay) == 0 {
			s.send(frame{typ: tPing, pay: []byte{1}})
		}
		return
	case tOpen:
		st := newStream(s, f.sid, bytes.Clone(f.pay))
		s.mu.Lock()
		if _, dup := s.streams[f.sid]; dup || s.dieErr != nil {
			s.mu.Unlock()
			return
		}
		s.streams[f.sid] = st
		s.mu.Unlock()
		select {
		case s.acceptCh <- st:
		default:
			st.Close()
		}
	case tData:
		s.mu.Lock()
		st := s.streams[f.sid]
		s.mu.Unlock()
		if st != nil {
			st.deliver(f.seq, f.pay)
		}
	case tWin:
		s.mu.Lock()
		st := s.streams[f.sid]
		s.mu.Unlock()
		if st != nil && len(f.pay) == 4 {
			st.addWin(int32(binary.BigEndian.Uint32(f.pay)))
		}
	case tClose, tFin, tFinAck:
		s.mu.Lock()
		st := s.streams[f.sid]
		s.mu.Unlock()
		if st == nil {
			return
		}
		switch {
		case f.typ == tClose:
			st.receiveClose(f.seq)
		case f.typ == tFin && st.supportsHalfClose():
			st.receiveWriteEOF(f.seq, f.pay)
		case f.typ == tFinAck && st.supportsHalfClose():
			st.receiveWriteEOFAck(f.seq, f.pay)
		}
	}
}

// ErrStreamIDsExhausted means every local (odd) stream ID is still in use.
var ErrStreamIDsExhausted = errors.New("cdt: all stream IDs in use")

func (s *Session) OpenStream(payload []byte) (*Stream, error) {
	s.mu.Lock()
	if s.dieErr != nil {
		s.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	id := s.nextID
	for s.streams[id] != nil {
		id += 2
		if id == s.nextID {
			s.mu.Unlock()
			return nil, ErrStreamIDsExhausted
		}
	}
	s.nextID = id + 2
	st := newStream(s, id, payload)
	st.openPath.Store(s.pickPath())
	s.streams[id] = st
	s.mu.Unlock()
	s.sha.jitter()
	if err := s.enqueue(frame{typ: tOpen, sid: id, pay: payload}, st); err != nil {
		st.forget()
		st.remoteClose()
		return nil, err
	}
	return st, nil
}

func (s *Session) AcceptStream() (*Stream, error) {
	select {
	case st := <-s.acceptCh:
		select {
		case <-s.closed:
			return nil, io.ErrClosedPipe
		default:
			return st, nil
		}
	case <-s.closed:
		return nil, io.ErrClosedPipe
	}
}

type Stream struct {
	s           *Session
	id          uint16
	open        []byte
	mu          sync.Mutex
	cond        *sync.Cond
	buf         bytes.Buffer
	tlsRx       *tlsReceiveQueue
	tlsTx       chan struct{}
	pkts        [][]byte
	packetBytes int
	done        chan struct{} // closed under mu on local or remote close
	dgram       bool
	win         int32
	used        int32
	last        time.Time
	eof         bool // full shutdown, not directional FIN
	peerEOF     bool
	writeEOF    bool
	writeMu     sync.Mutex // serializes writes and write EOF on TLS streams
	finDone     chan struct{}
	finErr      error // immutable once finDone closes
	finAck      chan struct{}
	finSeq      atomic.Uint32
	closed      bool

	// Only writeLoop touches sendSeq and txClosed. The opener releases its
	// lane as soon as the first response proves the peer has seen OPEN.
	sendSeq  uint32
	txClosed bool
	openPath atomic.Pointer[sessionPath]

	// Receive state is guarded by mu. finTimer is non-nil while draining
	// a close that arrived ahead of its final data on another lane.
	finTimer     *time.Timer
	finalSeq     uint32
	readErr      error
	recvSeq      uint32
	rbuf         map[uint32][]byte
	reorderBytes int // sum of payload lengths in rbuf, guarded by mu
}

func newStream(s *Session, id uint16, payload []byte) *Stream {
	st := &Stream{s: s, id: id, open: payload, win: initWindow, done: make(chan struct{})}
	st.dgram = bytes.HasPrefix(payload, []byte("udp://"))
	if s.tlsLease && !st.dgram {
		st.tlsRx = &tlsReceiveQueue{}
		st.tlsTx = make(chan struct{}, tlsQueuedPerStream)
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

func (st *Stream) Datagram() bool {
	return st.dgram
}

// A pending FIN stops writers immediately; readers can still drain the tail.
func (st *Stream) reserve(n int, packet bool) (slow bool, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for st.win < int32(n) && !st.eof && !st.writeEOF && st.finTimer == nil {
		st.cond.Wait()
	}
	if st.eof || st.writeEOF || st.finTimer != nil {
		return false, io.ErrClosedPipe
	}
	st.win -= int32(n)
	if !packet && time.Since(st.last) > 200*time.Millisecond {
		st.last = time.Now()
		slow = true
	}
	return slow, nil
}

func (st *Stream) WritePacket(p []byte) error {
	if len(p) > maxChunk {
		return errors.New("cdt: datagram too large")
	}
	_, err := st.reserve(len(p), true)
	if err != nil {
		return err
	}
	return st.s.enqueue(frame{typ: tData, sid: st.id, pay: p}, st)
}

func (st *Stream) ReadPacket() ([]byte, error) {
	st.mu.Lock()
	for len(st.pkts) == 0 && !st.eof && !st.closed {
		st.cond.Wait()
	}
	if len(st.pkts) == 0 {
		closed := st.closed
		st.mu.Unlock()
		if closed {
			return nil, io.ErrClosedPipe
		}
		return nil, io.EOF
	}
	p := st.pkts[0]
	st.pkts[0] = nil
	st.pkts = st.pkts[1:]
	st.packetBytes -= len(p)
	st.used += int32(len(p))
	credit := int32(0)
	if st.used >= creditStep {
		credit = st.used
		st.used = 0
	}
	st.mu.Unlock()
	if credit > 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(credit))
		st.s.enqueue(frame{typ: tWin, sid: st.id, pay: b[:]}, st)
	}
	return p, nil
}

func (st *Stream) Open() []byte {
	return st.open
}

func (st *Stream) ID() uint16 {
	return st.id
}

func (st *Stream) deliver(seq uint32, b []byte) {
	if st.openPath.Load() != nil {
		st.openPath.Store(nil)
	}
	st.mu.Lock()
	if st.closed || st.eof {
		st.mu.Unlock()
		return
	}
	if st.peerEOF {
		st.mu.Unlock()
		st.Close() // authenticated DATA after FIN is a stream protocol error
		return
	}
	if st.dgram {
		if len(st.pkts) >= maxQueuedPackets || st.packetBytes+len(b) > maxBuffer {
			st.mu.Unlock()
			st.Close()
			return
		}
		p := make([]byte, len(b))
		copy(p, b)
		st.pkts = append(st.pkts, p)
		st.packetBytes += len(p)
		st.cond.Broadcast()
		st.mu.Unlock()
		return
	}
	// Serial-number arithmetic handles wrap. Credit and the reordering
	// bound keep the window well below half the uint32 sequence space.
	if int32(seq-st.recvSeq) < 0 || (st.finTimer != nil && int32(seq-st.finalSeq) >= 0) {
		st.mu.Unlock()
		return
	}
	if _, dup := st.rbuf[seq]; dup {
		st.mu.Unlock()
		return
	}
	if st.buf.Len()+st.reorderBytes+len(b) > maxBuffer ||
		(seq != st.recvSeq && len(st.rbuf) >= maxReorderFrames) {
		st.mu.Unlock()
		st.Close()
		return
	}
	if seq != st.recvSeq {
		if st.rbuf == nil {
			st.rbuf = make(map[uint32][]byte)
		}
		st.rbuf[seq] = bytes.Clone(b)
		st.reorderBytes += len(b)
		st.mu.Unlock()
		return
	}
	if len(st.rbuf) > 0 && st.buf.Len() == 0 {
		// A gap has just closed. Reserve once rather than repeatedly
		// doubling and copying the receive buffer as frames drain.
		st.buf.Grow(len(b) + st.reorderBytes)
	}
	st.buf.Write(b)
	st.recvSeq++
	for len(st.rbuf) > 0 && (st.finTimer == nil || st.recvSeq != st.finalSeq) {
		next, ok := st.rbuf[st.recvSeq]
		if !ok {
			break
		}
		st.buf.Write(next)
		delete(st.rbuf, st.recvSeq)
		st.reorderBytes -= len(next)
		st.recvSeq++
	}
	if st.finTimer != nil && st.recvSeq == st.finalSeq {
		st.finishLocked()
		st.mu.Unlock()
		st.forget()
		return
	}
	st.cond.Broadcast()
	st.mu.Unlock()
}

// receiveClose treats a nonzero CLOSE sequence as the next expected DATA
// sequence. Old senders and datagram streams use zero (immediate close).
// Keep the stream addressable while late frames arrive, but never forever.
func (st *Stream) receiveClose(final uint32) {
	st.mu.Lock()
	if st.eof || st.finTimer != nil {
		st.mu.Unlock()
		return
	}
	if !st.dgram && final != 0 && int32(final-st.recvSeq) > 0 {
		st.finalSeq = final
		close(st.done)
		st.cond.Broadcast()
		st.finTimer = time.AfterFunc(finGrace, st.expireClose)
		st.mu.Unlock()
		return
	}
	st.finishLocked()
	st.mu.Unlock()
	st.forget()
}

func (st *Stream) expireClose() {
	st.remoteClose()
	st.forget()
}

// finishLocked preserves readable bytes and packets, discarding only gaps
// that can no longer be filled. The caller holds st.mu.
func (st *Stream) finishLocked() {
	if !st.eof {
		st.eof = true
		if st.finTimer != nil {
			st.finTimer.Stop()
			st.finTimer = nil
			if st.recvSeq != st.finalSeq {
				st.readErr = io.ErrUnexpectedEOF
			}
		} else {
			close(st.done)
		}
		st.rbuf = nil
		st.reorderBytes = 0
		st.cond.Broadcast()
	}
}

func (st *Stream) remoteClose() {
	st.mu.Lock()
	st.finishLocked()
	st.mu.Unlock()
}

func (st *Stream) addWin(n int32) {
	if st.openPath.Load() != nil {
		st.openPath.Store(nil)
	}
	st.mu.Lock()
	st.win += n
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) Read(p []byte) (int, error) {
	st.mu.Lock()
	pending := st.buf.Len
	if st.tlsRx != nil {
		pending = func() int { return st.tlsRx.bytes }
	}
	for pending() == 0 && !st.eof && !st.closed && !st.peerEOF {
		st.cond.Wait()
	}
	if pending() == 0 {
		closed, err := st.closed, st.readErr
		if err == nil && st.eof && !st.peerEOF && st.supportsHalfClose() {
			err = io.ErrUnexpectedEOF
		}
		st.mu.Unlock()
		if closed {
			return 0, io.ErrClosedPipe
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	var n int
	if st.tlsRx != nil {
		n = st.tlsRx.read(p)
	} else {
		n, _ = st.buf.Read(p)
	}
	pipeAdd(&pipeStream, n)
	st.used += int32(n)
	credit := int32(0)
	if st.used >= creditStep {
		credit = st.used
		st.used = 0
	}
	st.mu.Unlock()
	if credit > 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(credit))
		st.s.enqueue(frame{typ: tWin, sid: st.id, pay: b[:]}, st)
	}
	return n, nil
}

func (st *Stream) Write(p []byte) (int, error) {
	if st.supportsHalfClose() {
		st.writeMu.Lock()
		defer st.writeMu.Unlock()
	}
	total := 0
	if st.s.tr != nil {
		st.s.tr.addIn(len(p))
	}
	for len(p) > 0 {
		n := len(p)
		if lim := st.s.sha.FrameChunk(); n > lim {
			n = lim
		}
		slow, err := st.reserve(n, false)
		if err != nil {
			return total, err
		}
		if slow {
			st.s.sha.jitter()
		}
		if err := st.s.enqueue(frame{typ: tData, sid: st.id, pay: p[:n]}, st); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (st *Stream) Close() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	if st.tlsRx != nil {
		st.tlsRx.drain()
	}
	st.finishLocked()
	st.mu.Unlock()
	if st.forget() {
		if st.s.ownedServer {
			if !st.s.enqueueOwnedClose(st) {
				st.s.abortOwnedQueue()
			}
		} else {
			st.s.enqueue(frame{typ: tClose, sid: st.id}, st)
		}
	}
	return nil
}

// A delayed FIN timeout must not delete a later stream that reused the ID.
func (st *Stream) forget() bool {
	st.s.mu.Lock()
	owned := st.s.streams[st.id] == st
	if owned {
		delete(st.s.streams, st.id)
	}
	st.s.mu.Unlock()
	return owned
}

var (
	traceOn   = os.Getenv("CDT_TRACE") != ""
	traceReg  sync.Map
	traceDump sync.Mutex
)

type traceStat struct {
	mu   sync.Mutex
	n    [8]int64
	byt  [8]int64
	hist map[int]int
	inp  map[int]int
}

func newTraceStat() *traceStat {
	return &traceStat{hist: make(map[int]int, 4096), inp: make(map[int]int, 4096)}
}

func (t *traceStat) add(typ, size int) {
	if typ < 0 || typ >= 8 {
		return
	}
	t.mu.Lock()
	t.n[typ]++
	t.byt[typ] += int64(size)
	t.hist[size]++
	t.mu.Unlock()
}

func (t *traceStat) addIn(n int) {
	t.mu.Lock()
	t.inp[n]++
	t.mu.Unlock()
}

func (t *traceStat) dump(tag string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var total int64
	for i := 0; i < 8; i++ {
		if t.n[i] > 0 {
			fmt.Fprintf(os.Stderr, "TRACE %s typ=%d n=%d bytes=%d\n", tag, i, t.n[i], t.byt[i])
			total += t.byt[i]
		}
	}
	fmt.Fprintf(os.Stderr, "TRACE %s total_bytes=%d\n", tag, total)
	kept := 0
	for size, cnt := range t.inp {
		if cnt > 50 {
			fmt.Fprintf(os.Stderr, "TRACE %s input=%d n=%d\n", tag, size, cnt)
			kept++
			if kept > 20 {
				break
			}
		}
	}
	kept = 0
	for size, cnt := range t.hist {
		if cnt > 50 {
			fmt.Fprintf(os.Stderr, "TRACE %s size=%d n=%d\n", tag, size, cnt)
			kept++
			if kept > 20 {
				break
			}
		}
	}
}

func TraceDump() {
	traceDump.Lock()
	defer traceDump.Unlock()
	i := 0
	traceReg.Range(func(k, v any) bool {
		i++
		v.(*traceStat).dump(fmt.Sprintf("s%d", i))
		return true
	})
}
