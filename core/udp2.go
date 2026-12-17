package cdt

import (
	"crypto/ecdh"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
)

var u2statsOn = os.Getenv("CDT_U2STATS") != ""

const (
	u2Data     = 1
	u2Ack      = 2
	u2Hello    = 3
	u2HelloAck = 4
	u2Hdr      = 21
	u2PubLen   = 32
	u2MacLen   = 32
	u2Seg      = 1316
	u2Win      = 1024
)

type u2seg struct {
	seq   uint32
	data  []byte
	first time.Time
	sent  time.Time
	tries int
}

type u2conn struct {
	c      *net.UDPConn
	remote *net.UDPAddr
	id     uint32

	mu       sync.Mutex
	out      []byte
	outOff   int
	waiting  map[uint32]*u2seg
	nextSeq  uint32
	tokens   float64
	rate     float64
	maxRate  float64
	srtt     time.Duration
	rttvar   time.Duration
	dupAck   uint32
	lastAck  uint32
	hiSack   uint32
	acked    int64
	lost     int64
	recvSeg  int64
	txSeg    int64
	ackSeg   int64
	ackedTot int64

	txKey []byte
	rxKey []byte
	// hopPorts, when set, is the destination port pool. Every outgoing packet
	// picks a port from it, so a single blocked or throttled port does not stop
	// the session and the traffic is not concentrated on one port number.
	hopPorts []int

	rcvMu   sync.Mutex
	rcvNext uint32
	rbuf    map[uint32][]byte

	own             bool
	pend            [][]byte
	pendMu          sync.Mutex
	sig             chan struct{}
	u2HandshakeDone bool
	left            []byte
	closed          chan struct{}
	once            sync.Once
	rdl             time.Time
}

// u2nonce derives the per-packet nonce from the plaintext sequence number. The
// type byte and the ack/sack fields are encrypted, while the connection id and
// sequence stay clear so the peer can demux and order packets without state.
func u2nonce(seq uint32) []byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], uint64(seq))
	return n[:]
}

// u2crypt applies the header keystream in place. Encryption and decryption are
// the same operation, so sealing and opening share this function.
func u2crypt(key, b []byte) {
	if key == nil || len(b) < u2Hdr {
		return
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, u2nonce(binary.BigEndian.Uint32(b[5:])))
	if err != nil {
		return
	}
	stream.XORKeyStream(b[0:1], b[0:1])
	stream.XORKeyStream(b[9:21], b[9:21])
}

func (u *u2conn) sealHdr(b []byte) { u2crypt(u.txKey, b) }
func (u *u2conn) openHdr(b []byte) { u2crypt(u.rxKey, b) }

// u2dirKey binds one direction label into the header key. Client and server use
// different labels so the two directions never share a keystream, which would
// let an observer XOR two ciphertexts with the same packet number back into
// plaintext relationships.
func u2dirKey(secret, shared []byte, label string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cdt-u2-hdr-v1"))
	m.Write(shared)
	m.Write([]byte(label))
	return m.Sum(nil)[:32]
}

func u2deriveKeys(secret, priv, peerPub []byte, client bool) (tx, rx []byte, err error) {
	curve := ecdh.X25519()
	pk, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pp, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, nil, err
	}
	shared, err := pk.ECDH(pp)
	if err != nil {
		return nil, nil, err
	}
	c2s := u2dirKey(secret, shared, "c2s")
	s2c := u2dirKey(secret, shared, "s2c")
	if client {
		return c2s, s2c, nil
	}
	return s2c, c2s, nil
}

func u2mac(secret, a, b []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cdt-u2-hs-v1"))
	m.Write(a)
	m.Write(b)
	return m.Sum(nil)
}

func u2hdr(b []byte, typ byte, id, seq, ack uint32, bits uint64) {
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], id)
	binary.BigEndian.PutUint32(b[5:], seq)
	binary.BigEndian.PutUint32(b[9:], ack)
	binary.BigEndian.PutUint64(b[13:], bits)
}

type u2Listener struct {
	c      *net.UDPConn
	rate   float64
	ch     chan *u2conn
	secret []byte
	reg    *u2registry
}

// u2registry holds the connections and the accept queue shared by every socket
// a listener owns. Port hopping makes the client send each packet to a different
// destination port, so a session has to be visible from all of them.
type u2registry struct {
	mu     sync.Mutex
	conns  map[uint32]*u2conn
	ch     chan *u2conn
	secret []byte
	rate   float64
}

func newU2Registry(mbps float64, secret []byte) *u2registry {
	return &u2registry{
		conns:  map[uint32]*u2conn{},
		ch:     make(chan *u2conn, 64),
		secret: secret,
		rate:   mbps,
	}
}

func (r *u2registry) lookup(id uint32) *u2conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns[id]
}

func ListenUDP2(addr string, mbps float64, secret []byte) (*u2Listener, error) {
	return listenUDP2Ports(addr, nil, mbps, secret)
}

// ListenUDP2Hop listens on addr and additionally on every port in ports, all
// sharing one connection table. The client may send successive packets to
// different ports, so replies have to be routable from any of them.
func ListenUDP2Hop(addr string, ports []int, mbps float64, secret []byte) (*u2Listener, error) {
	return listenUDP2Ports(addr, ports, mbps, secret)
}

func listenUDP2Ports(addr string, ports []int, mbps float64, secret []byte) (*u2Listener, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", a)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)

	reg := newU2Registry(mbps, secret)
	l := &u2Listener{c: c, rate: mbps, ch: reg.ch, secret: secret, reg: reg}
	go l.loop()

	for _, p := range ports {
		if p == a.Port {
			continue
		}
		pa := &net.UDPAddr{IP: a.IP, Port: p}
		pc, perr := net.ListenUDP("udp", pa)
		if perr != nil {
			log.Printf("cdt: udp2 hop port %d: %v", p, perr)
			continue
		}
		pc.SetReadBuffer(4 << 20)
		pc.SetWriteBuffer(4 << 20)
		extra := &u2Listener{c: pc, rate: mbps, ch: reg.ch, secret: secret, reg: reg}
		go extra.loop()
	}
	return l, nil
}

func (l *u2Listener) Addr() net.Addr { return l.c.LocalAddr() }

func (l *u2Listener) Accept() (Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, errors.New("listener closed")
	}
	return c, nil
}

func (l *u2Listener) Close() error { return l.c.Close() }

func (l *u2Listener) loop() {
	buf := make([]byte, u2Seg+u2Hdr+rtpHeaderLen+8)
	for {
		n, addr, err := l.c.ReadFromUDP(buf)
		if err != nil {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if n < stunHeaderLen {
			continue
		}
		// A WebRTC session on the wire starts with a STUN connectivity check and
		// then carries media as RTP. Try the handshake shape first.
		if hs, msgType, txid, ok := stunUnwrap(buf[:n]); ok && msgType == stunBindingRequest {
			l.handleHello(hs, txid, addr)
			continue
		}
		pkt, _, ssrc, ok := rtpUnwrap(buf[:n])
		if !ok || len(pkt) < u2Hdr {
			continue
		}
		if nc := l.reg.lookup(ssrc); nc != nil {
			nc.feed(pkt[0], pkt)
		}
	}
}

// handleHello answers a STUN connectivity check that carries a valid CDT
// handshake. Anything else is left unanswered, which is what an ICE agent does
// with a check it cannot verify.
func (l *u2Listener) handleHello(hs []byte, txid [12]byte, addr *net.UDPAddr) {
	if len(hs) < 4+u2PubLen+u2MacLen {
		return
	}
	id := binary.BigEndian.Uint32(hs[0:])
	clientPub := append([]byte(nil), hs[4:4+u2PubLen]...)
	mac := hs[4+u2PubLen : 4+u2PubLen+u2MacLen]
	if !hmac.Equal(mac, u2mac(l.secret, clientPub, nil)) {
		return
	}
	l.reg.mu.Lock()
	if oldc, ok := l.reg.conns[id]; ok {
		oldc.once.Do(func() { close(oldc.closed) })
		delete(l.reg.conns, id)
	}
	l.reg.mu.Unlock()
	curve := ecdh.X25519()
	priv, gerr := curve.GenerateKey(crand.Reader)
	if gerr != nil {
		return
	}
	txk, rxk, kerr := u2deriveKeys(l.secret, priv.Bytes(), clientPub, false)
	if kerr != nil {
		return
	}
	nc := &u2conn{
		c: l.c, remote: addr, id: id,
		waiting: map[uint32]*u2seg{}, rbuf: map[uint32][]byte{}, nextSeq: 1,
		sig: make(chan struct{}, 1), closed: make(chan struct{}),
		rate: l.reg.rate * 1e6 / 8, maxRate: 256e6 / 8,
		srtt: 100 * time.Millisecond, rttvar: 50 * time.Millisecond,
		txKey: txk, rxKey: rxk,
	}
	l.reg.mu.Lock()
	l.reg.conns[id] = nc
	l.reg.mu.Unlock()
	go nc.pump()
	go nc.watchStats()
	select {
	case l.reg.ch <- nc:
	default:
	}

	reply := make([]byte, 4+u2PubLen+u2MacLen)
	binary.BigEndian.PutUint32(reply[0:], id)
	copy(reply[4:], priv.PublicKey().Bytes())
	copy(reply[4+u2PubLen:], u2mac(l.secret, clientPub, priv.PublicKey().Bytes()))
	out := make([]byte, stunHeaderLen+4+len(reply)+8)
	out = stunWrap(out, reply, stunBindingResponse, txid)
	l.c.WriteToUDP(out, addr)
}

func DialUDP2(addr, secret string, mbps, _ float64) (Conn, error) {
	return dialUDP2(addr, secret, mbps, nil)
}

// DialUDP2Hop connects with port hopping: every outgoing packet may take a
// different destination port from ports. The server must listen on all of them
// (see ListenUDP2Hop).
func DialUDP2Hop(addr, secret string, mbps float64, ports []int) (Conn, error) {
	if len(ports) < 2 {
		return DialUDP2(addr, secret, mbps, 0)
	}
	return dialUDP2(addr, secret, mbps, ports)
}

func dialUDP2(addr, secret string, mbps float64, hopPorts []int) (Conn, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	// A connected socket cannot change destination port per packet, so hopping
	// uses an unconnected one and writes with WriteToUDP.
	var c *net.UDPConn
	if len(hopPorts) > 0 {
		c, err = net.ListenUDP("udp", nil)
	} else {
		c, err = net.DialUDP("udp", nil, a)
	}
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)
	id := rand.Uint32()
	if id == 0 {
		id = 1
	}
	nc := &u2conn{
		c: c, remote: a, id: id,
		waiting: map[uint32]*u2seg{}, rbuf: map[uint32][]byte{}, nextSeq: 1,
		sig: make(chan struct{}, 1), closed: make(chan struct{}),
		rate: mbps * 1e6 / 8, maxRate: 256e6 / 8,
		srtt: 100 * time.Millisecond, rttvar: 50 * time.Millisecond, own: true,
		hopPorts: hopPorts,
	}
	// X25519 handshake: proves both sides know the secret and yields a header
	// key that never appears on the wire in clear.
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(crand.Reader)
	if err != nil {
		c.Close()
		return nil, err
	}
	myPub := priv.PublicKey().Bytes()
	hs := make([]byte, 4+u2PubLen+u2MacLen)
	binary.BigEndian.PutUint32(hs[0:], id)
	copy(hs[4:], myPub)
	copy(hs[4+u2PubLen:], u2mac([]byte(secret), myPub, nil))

	var txid [12]byte
	if _, rerr := crand.Read(txid[:]); rerr != nil {
		c.Close()
		return nil, rerr
	}
	hello := make([]byte, stunHeaderLen+4+len(hs)+8)
	hello = stunWrap(hello, hs, stunBindingRequest, txid)

	var peerPub []byte
	for i := 0; i < 10; i++ {
		if len(hopPorts) > 0 {
			c.WriteToUDP(hello, nc.hopTarget())
		} else {
			c.Write(hello)
		}
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 512)
		var n int
		var rerr error
		if len(hopPorts) > 0 {
			n, _, rerr = c.ReadFromUDP(buf)
		} else {
			n, rerr = c.Read(buf)
		}
		if rerr != nil || n < stunHeaderLen {
			continue
		}
		body, msgType, gotTxid, ok := stunUnwrap(buf[:n])
		if !ok || msgType != stunBindingResponse || gotTxid != txid {
			continue
		}
		if len(body) < 4+u2PubLen+u2MacLen {
			continue
		}
		if binary.BigEndian.Uint32(body[0:]) != id {
			continue
		}
		pp := body[4 : 4+u2PubLen]
		mac := body[4+u2PubLen : 4+u2PubLen+u2MacLen]
		if !hmac.Equal(mac, u2mac([]byte(secret), myPub, pp)) {
			continue
		}
		peerPub = append([]byte(nil), pp...)
		break
	}
	if peerPub == nil {
		c.Close()
		return nil, errors.New("cdt: udp2 handshake failed")
	}
	txKey, rxKey, err := u2deriveKeys([]byte(secret), priv.Bytes(), peerPub, true)
	if err != nil {
		c.Close()
		return nil, err
	}
	nc.txKey = txKey
	nc.rxKey = rxKey
	c.SetReadDeadline(time.Time{})
	nc.setup()
	nc.u2HandshakeDone = true
	go nc.pump()
	go nc.watchStats()
	return nc, nil
}

func (u *u2conn) setup() {
	u.maxRate = u.rate * 8
}

func (u *u2conn) watchStats() {
	if !u2statsOn {
		return
	}
	for {
		select {
		case <-u.closed:
			return
		case <-time.After(5 * time.Second):
			u.rcvMu.Lock()
			rn, rb := u.rcvNext, len(u.rbuf)
			u.rcvMu.Unlock()
			u.pendMu.Lock()
			pn := len(u.pend)
			u.pendMu.Unlock()
			u.mu.Lock()
			hi := u.hiSack
			u.mu.Unlock()
			log.Printf("u2cli recv=%d hi=%d rcvNext=%d rbuf=%d pend=%d", atomic.LoadInt64(&u.recvSeg), hi, rn, rb, pn)
		}
	}
}

func (u *u2conn) pump() {
	rbuf := make([]byte, u2Seg+u2Hdr+rtpHeaderLen+8)
	if u.own {
		go func() {
			for {
				var n int
				var err error
				if len(u.hopPorts) > 0 {
					// Hopping uses an unconnected socket, so replies must be read
					// with ReadFromUDP; the source port varies per packet.
					n, _, err = u.c.ReadFromUDP(rbuf)
				} else {
					n, err = u.c.Read(rbuf)
				}
				if err != nil {
					select {
					case <-u.closed:
					default:
						u.Close()
					}
					return
				}
				pkt, _, _, ok := rtpUnwrap(rbuf[:n])
				if !ok || len(pkt) < u2Hdr {
					continue
				}
				u.feed(pkt[0], pkt)
			}
		}()
	}

	tk := time.NewTicker(500 * time.Microsecond)
	rt := time.NewTicker(20 * time.Millisecond)
	pr := time.NewTicker(500 * time.Millisecond)
	st := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	defer rt.Stop()
	defer pr.Stop()
	defer st.Stop()
	last := time.Now()
	var segs [u2Seg + u2Hdr]byte
	for {
		select {
		case <-u.closed:
			return
		case <-tk.C:
			now := time.Now()
			dt := now.Sub(last).Seconds()
			last = now
			u.mu.Lock()
			if u.rate > 0 {
				u.tokens += u.rate * dt
				if u.tokens > u.rate*0.05 {
					u.tokens = u.rate * 0.05
				}
			}
			for len(u.waiting) < u2Win && len(u.out)-u.outOff > 0 && u.tokens >= float64(u2Seg) {
				n := len(u.out) - u.outOff
				if n > u2Seg {
					n = u2Seg
				}
				seq := u.nextSeq
				u.nextSeq++
				data := append([]byte(nil), u.out[u.outOff:u.outOff+n]...)
				u.outOff += n
				if u.outOff > 1<<20 && u.outOff*2 > len(u.out) {
					u.out = append([]byte(nil), u.out[u.outOff:]...)
					u.outOff = 0
				}
				u.waiting[seq] = &u2seg{seq: seq, data: data, sent: now, first: now}
				u.tokens -= float64(n + u2Hdr)
				u.mu.Unlock()
				u2hdr(segs[:], u2Data, u.id, seq, u.rcvAck(), u.rcvBits())
				copy(segs[u2Hdr:], data)
				u.send(segs[:u2Hdr+n])
				u.mu.Lock()
			}
			u.mu.Unlock()
		case <-rt.C:
			now := time.Now()
			u.mu.Lock()
			rto := u.srtt + 4*u.rttvar
			if rto > 400*time.Millisecond {
				rto = 400 * time.Millisecond
			}
			if rto < 60*time.Millisecond {
				rto = 60 * time.Millisecond
			}
			if rto < 30*time.Millisecond {
				rto = 30 * time.Millisecond
			}
			if rto > time.Second {
				rto = time.Second
			}
			budget := 8
			if u.hiSack > u.lastAck {
				for sq := u.lastAck + 1; sq <= u.hiSack && budget > 0; sq++ {
					s, ok := u.waiting[sq]
					if !ok {
						continue
					}
					s.tries++
					s.sent = now
					u.lost++
					u2hdr(segs[:], u2Data, u.id, s.seq, u.rcvAck(), u.rcvBits())
					copy(segs[u2Hdr:], s.data)
					u.send(segs[:u2Hdr+len(s.data)])
					budget--
				}
			}
			for _, sq := range u.pendingSeqs() {
				if budget <= 0 {
					break
				}
				s, ok := u.waiting[sq]
				if !ok {
					continue
				}
				if now.Sub(s.sent) > rto {
					s.tries++
					s.sent = now
					u.lost++
					u2hdr(segs[:], u2Data, u.id, s.seq, u.rcvAck(), u.rcvBits())
					copy(segs[u2Hdr:], s.data)
					u.send(segs[:u2Hdr+len(s.data)])
					budget--
				}
			}
			u.mu.Unlock()
		case <-st.C:
			if u2statsOn {
				u.mu.Lock()
				tx := atomic.SwapInt64(&u.txSeg, 0)
				ac := atomic.SwapInt64(&u.ackSeg, 0)
				at := atomic.SwapInt64(&u.ackedTot, 0)
				// The lowest outstanding sequence is the one blocking the peer's
				// in-order delivery; logging it shows whether repair is chasing
				// the right segment.
				lo := uint32(0)
				for sq := range u.waiting {
					if lo == 0 || sq < lo {
						lo = sq
					}
				}
				log.Printf("u2stats inflight=%d srtt=%v lo=%d hi=%d queued=%d rate=%.0f | per5s tx=%d ackPkt=%d ackedSeg=%d | cum recv=%d",
					len(u.waiting), u.srtt, lo, u.hiSack, len(u.out)-u.outOff, u.rate, tx, ac, at, atomic.LoadInt64(&u.recvSeg))
				u.mu.Unlock()
			}
		case <-pr.C:
			u.mu.Lock()
			u.acked = 0
			u.lost = 0
			u.mu.Unlock()
		}
	}
}

// hopTarget returns the destination for the next packet. With no hop pool it is
// the fixed remote address.
func (u *u2conn) hopTarget() *net.UDPAddr {
	if len(u.hopPorts) == 0 {
		return u.remote
	}
	dst := *u.remote
	dst.Port = u.hopPorts[rand.Intn(len(u.hopPorts))]
	return &dst
}

func (u *u2conn) send(b []byte) {
	if len(b) < u2Hdr {
		return
	}
	if u2statsOn && b[0] == u2Data {
		atomic.AddInt64(&u.txSeg, 1)
	}
	u.sealHdr(b)
	// Media frames leave the host shaped as RTP so the stream looks like the
	// video leg of a WebRTC call rather than a private protocol.
	seq := binary.BigEndian.Uint32(b[5:])
	frame := make([]byte, rtpHeaderLen+len(b)+4)
	out := rtpWrap(frame, b, uint16(seq), u.id, rtpTimestamp(seq))
	if u.own {
		if len(u.hopPorts) > 0 {
			u.c.WriteToUDP(out, u.hopTarget())
			return
		}
		u.c.Write(out)
		return
	}
	u.c.WriteToUDP(out, u.remote)
}

func (u *u2conn) rcvAck() uint32 {
	u.rcvMu.Lock()
	defer u.rcvMu.Unlock()
	if u.rcvNext == 0 {
		return 0
	}
	return u.rcvNext - 1
}

func (u *u2conn) rcvBits() uint64 {
	u.rcvMu.Lock()
	defer u.rcvMu.Unlock()
	var bits uint64
	for i := uint32(0); i < 64; i++ {
		if _, ok := u.rbuf[u.rcvNext+i]; ok {
			bits |= 1 << i
		}
	}
	return bits
}

func (u *u2conn) feed(typ byte, b []byte) {
	// The peer encrypts typ together with the ack/sack fields, so the
	// type byte read off the wire is ciphertext: decrypt, then re-read.
	u.openHdr(b)
	typ = b[0]
	if u2statsOn {
		atomic.AddInt64(&u.recvSeg, 1)
	}

	if typ == u2Hello || typ == u2HelloAck {
		return
	}
	seq := binary.BigEndian.Uint32(b[5:])
	if typ == u2Ack {
		if u2statsOn {
			atomic.AddInt64(&u.ackSeg, 1)
		}
		u.onAck(seq, binary.BigEndian.Uint64(b[13:]))
		return
	}
	ack := binary.BigEndian.Uint32(b[9:])
	bits := binary.BigEndian.Uint64(b[13:])
	u.onAck(ack, bits)

	u.rcvMu.Lock()
	if u.rcvNext == 0 {
		u.rcvNext = 1
	}
	if seq < u.rcvNext {
		u.rcvMu.Unlock()
		return
	}
	if _, dup := u.rbuf[seq]; dup {
		u.rcvMu.Unlock()
		return
	}
	u.rbuf[seq] = append([]byte(nil), b[u2Hdr:]...)
	var flush [][]byte
	for {
		d, ok := u.rbuf[u.rcvNext]
		if !ok {
			break
		}
		delete(u.rbuf, u.rcvNext)
		u.rcvNext++
		flush = append(flush, d)
	}
	u.rcvMu.Unlock()
	for _, d := range flush {
		u.push(d)
	}
	ab := make([]byte, u2Hdr)
	u2hdr(ab, u2Ack, u.id, u.rcvAck(), 0, u.rcvBits())
	u.send(ab)
}

func (u *u2conn) onAck(ack uint32, bits uint64) {
	u.mu.Lock()
	if u2statsOn && u.dupAck < 20 {
		var mn, mx uint32
		first := true
		for k := range u.waiting {
			if first {
				mn, mx, first = k, k, false
				continue
			}
			if k < mn {
				mn = k
			}
			if k > mx {
				mx = k
			}
		}
		log.Printf("u2ack got=%d bits=%x n=%d min=%d max=%d lastAck=%d", ack, bits, len(u.waiting), mn, mx, u.lastAck)
	}
	cumDel := 0
	var sample time.Duration
	hasSample := false
	// Take the youngest acknowledged segment, not the newest sequence. Acks are
	// cumulative, so one ack can cover the whole window; the highest sequence in
	// it was queued behind everything else and its age includes the time spent
	// waiting in the send window (about a second at these rates). The smallest
	// age is the segment that left last and was acknowledged immediately, which
	// is the real round trip.
	for seq := range u.waiting {
		if seq <= ack {
			if sg := u.waiting[seq]; sg != nil && sg.tries == 0 {
				if age := time.Since(sg.first); !hasSample || age < sample {
					sample = age
					hasSample = true
				}
			}
			delete(u.waiting, seq)
			cumDel++
		}
	}
	if hasSample {
		u.sampleRTT(sample)
	}
	u.acked += int64(cumDel)
	if cumDel > 0 {
		atomic.AddInt64(&u.ackedTot, int64(cumDel))
	}
	if cumDel > 0 && ack > u.lastAck {
		u.lastAck = ack
	}
	hi := ack
	for i := uint(0); i < 64; i++ {
		if bits&(1<<i) == 0 {
			continue
		}
		sq := ack + 1 + uint32(i)
		if sq > hi {
			hi = sq
		}
		if s, ok := u.waiting[sq]; ok {
			// Selectively acknowledged segments can also have been queued for a
			// while, so only a segment that just left gives a usable sample.
			if s.tries == 0 {
				if age := time.Since(s.first); age < u.srtt*2 {
					u.sampleRTT(age)
				}
			}
			delete(u.waiting, sq)
			u.acked++
		}
	}
	if hi > u.hiSack {
		u.hiSack = hi
	}
	// sackGapRepair resends what the peer reported missing. The previous version
	// only inspected ack+1..ack+64, so with a deep receive buffer most holes were
	// never repaired at all. Walking the outstanding set in order and skipping the
	// bits the peer already has keeps the cost proportional to the work done.
	if ack > 0 && u.hiSack > ack {
		budget := 16
		segs := make([]byte, u2Seg+u2Hdr)
		for _, sq := range u.pendingSeqs() {
			if budget <= 0 {
				break
			}
			if sq <= ack {
				continue
			}
			if sq-ack > 64 {
				// The syndrome covers 64 sequences beyond the cumulative ack;
				// beyond that range the peer has said nothing about these
				// segments, so leave them to the retransmission timer.
				break
			}
			if bits&(1<<(sq-ack-1)) != 0 {
				continue
			}
			sg, ok := u.waiting[sq]
			if !ok || sg.tries > 12 {
				continue
			}
			sg.tries++
			sg.sent = time.Now()
			u2hdr(segs, u2Data, u.id, sg.seq, u.rcvAck(), u.rcvBits())
			copy(segs[u2Hdr:], sg.data)
			u.send(segs[:u2Hdr+len(sg.data)])
			budget--
		}
	}
	if ack == u.lastAck && u.hiSack > ack {
		u.dupAck++
	} else if ack > u.lastAck {
		u.lastAck = ack
		u.dupAck = 0
	}
	if u.dupAck >= 3 && u.hiSack > ack {
		for sq := ack + 1; sq <= u.hiSack; sq++ {
			s, ok := u.waiting[sq]
			if !ok {
				continue
			}
			s.tries++
			s.sent = time.Now()
			u.lost++
			b := make([]byte, u2Hdr+len(s.data))
			u2hdr(b, u2Data, u.id, s.seq, u.rcvAck(), u.rcvBits())
			copy(b[u2Hdr:], s.data)
			u.send(b)
			break
		}
		u.dupAck = 0
	}
	u.mu.Unlock()
}

// pendingSeqs returns outstanding sequence numbers in ascending order. Repair
// must target the lowest one first: the peer's in-order delivery is blocked by
// its lowest missing sequence, so retransmitting anything above it does not let
// any buffered data through.
func (u *u2conn) pendingSeqs() []uint32 {
	seqs := make([]uint32, 0, len(u.waiting))
	for seq := range u.waiting {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	return seqs
}

func (u *u2conn) sampleRTT(r time.Duration) {
	if r <= 0 {
		return
	}
	d := u.srtt - r
	if d < 0 {
		d = -d
	}
	u.rttvar = u.rttvar*3/4 + d/4
	u.srtt = u.srtt*7/8 + r/8
}

func (u *u2conn) Stats() string {
	u.mu.Lock()
	sent, wait, queued, acked, lost, rate := u.nextSeq, len(u.waiting), len(u.out)-u.outOff, u.acked, u.lost, u.rate
	u.mu.Unlock()
	u.rcvMu.Lock()
	next, buf := u.rcvNext, len(u.rbuf)
	u.rcvMu.Unlock()
	return fmt.Sprintf("sent=%d wait=%d queued=%d acked=%d lost=%d rate=%.0fB/s rcvNext=%d rbuf=%d", sent, wait, queued, acked, lost, rate, next, buf)
}

func (u *u2conn) push(d []byte) {
	u.pendMu.Lock()
	u.pend = append(u.pend, d)
	u.pendMu.Unlock()
	select {
	case u.sig <- struct{}{}:
	default:
	}
}

func (u *u2conn) pop() ([]byte, bool) {
	u.pendMu.Lock()
	defer u.pendMu.Unlock()
	if len(u.pend) == 0 {
		return nil, false
	}
	d := u.pend[0]
	u.pend = u.pend[1:]
	return d, true
}

func (u *u2conn) Read(p []byte) (int, error) {
	if len(u.left) > 0 {
		n := copy(p, u.left)
		u.left = u.left[n:]
		return n, nil
	}
	var timeout <-chan time.Time
	if !u.rdl.IsZero() {
		d := time.Until(u.rdl)
		if d <= 0 {
			return 0, errors.New("timeout")
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	for {
		if d, ok := u.pop(); ok {
			n := copy(p, d)
			if n < len(d) {
				u.left = d[n:]
			}
			return n, nil
		}
		select {
		case <-u.sig:
		case <-timeout:
			return 0, errors.New("timeout")
		case <-u.closed:
			return 0, errors.New("closed")
		}
	}
}

func (u *u2conn) Write(p []byte) (int, error) {
	u.mu.Lock()
	u.out = append(u.out, p...)
	u.mu.Unlock()
	return len(p), nil
}

func (u *u2conn) SetReadDeadline(t time.Time) error {
	u.rdl = t
	return nil
}

func (u *u2conn) Ping() error { return nil }

func (u *u2conn) Close() error {
	u.once.Do(func() {
		close(u.closed)
		u.c.Close()
	})
	return nil
}
