package cdt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
)

// ConfigureQUICCongestion configures this process before opening any QUIC
// sockets. An empty mode preserves environment overrides; the fallback is
// fixed at 100 Mbps, matching previous CDT releases.
func ConfigureQUICCongestion(mode string, rateMbps float64) error {
	if mode != "" && mode != "fixed" && mode != "cubic" {
		return errors.New("cdt: -quic-cc must be fixed or cubic")
	}
	if !(rateMbps >= 0 && rateMbps <= 100_000) || (rateMbps > 0 && rateMbps < .000008) {
		return errors.New("cdt: invalid -brutal-rate")
	}
	if mode == "cubic" && rateMbps != 0 {
		return errors.New("cdt: -brutal-rate requires fixed QUIC congestion control")
	}
	if mode == "cubic" {
		return os.Setenv("CDT_BRUTAL", "0")
	}
	if rateMbps > 0 {
		if err := os.Setenv("CDT_BRUTAL_RATE", strconv.FormatInt(int64(rateMbps*1_000_000), 10)); err != nil {
			return err
		}
	}
	if mode == "fixed" || rateMbps > 0 {
		return os.Setenv("CDT_BRUTAL", "1")
	}
	return nil
}

// A QUIC connection owns several independent lanes. A dialer additionally
// owns its transport and UDP socket; accepted connections share the listener's.
type quicOwner struct {
	c     quic.Connection
	tr    *quic.Transport
	lanes atomic.Int32
}

func (o *quicOwner) lane(s quic.Stream) *quicConn {
	o.lanes.Add(1)
	return &quicConn{s: s, owner: o}
}

func (o *quicOwner) close() {
	o.c.CloseWithError(0, "bye")
	if o.tr != nil {
		closeQUICTransport(o.tr)
	}
}

// quic.Transport.Close doesn't close a caller-supplied UDP socket.
func closeQUICTransport(tr *quic.Transport) error {
	return errors.Join(tr.Close(), tr.Conn.Close())
}

type quicConn struct {
	s     quic.Stream
	owner *quicOwner
	once  sync.Once
}

func (q *quicConn) Read(p []byte) (int, error)  { return q.s.Read(p) }
func (q *quicConn) Write(p []byte) (int, error) { return q.s.Write(p) }

func (q *quicConn) Close() error {
	q.once.Do(func() {
		// Session shutdown may overlap I/O. Stream.Close is write-side
		// only and must not run concurrently with Write.
		q.s.CancelRead(0)
		q.s.CancelWrite(0)
		if q.owner.lanes.Add(-1) == 0 {
			q.owner.close()
		}
	})
	return nil
}

func (q *quicConn) SetReadDeadline(t time.Time) error {
	return q.s.SetReadDeadline(t)
}

func (q *quicConn) Ping() error {
	return nil
}

// ProbeQUIC reports whether a QUIC handshake with the server completes within
// the timeout. It opens one connection, verifies the certificate through the
// pin hook, then closes it, so auto mode can rank transports by what actually
// works on this network instead of guessing.
func ProbeQUIC(addr, sni string, timeout time.Duration, pin func([][]byte, [][]*x509.Certificate) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cfg := &tls.Config{
		ServerName:            sni,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{ALPNH3},
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pin,
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	uc, err := quicUDPConn(nil)
	if err != nil {
		return err
	}
	defer uc.Close()
	tr := &quic.Transport{Conn: uc}
	defer tr.Close()
	conn, err := tr.Dial(ctx, uaddr, cfg, quicConfig())
	if err != nil {
		return err
	}
	conn.CloseWithError(0, "probe")
	return nil
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 5 * time.Minute,
		KeepAlivePeriod:                25 * time.Second,
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 16 << 20,
		MaxConnectionReceiveWindow:     128 << 20,
		EnableDatagrams:                false,
		DisablePathMTUDiscovery:        false,
		MaxIncomingStreams:             64,
	}
}

func quicUDPConn(addr *net.UDPAddr) (*net.UDPConn, error) {
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(8 << 20)
	c.SetWriteBuffer(8 << 20)
	return c, nil
}

// QUICListener accepts streams from any number of QUIC connections. A single
// connection can carry several streams, which is how one session gets multiple
// independent ordered lanes over one five-tuple: SCTP's useful property without
// needing an SCTP stack on the client.
const (
	quicPendingSetups = 64
	quicSetupTimeout  = 15 * time.Second
)

type quicSessionAccept struct {
	shaper     *Shaper
	secrets    *SecretSet
	bonds      *BondRegistry
	setupSlots chan struct{}
	ready      chan *Session
}

type QUICListener struct {
	sessions *quicSessionAccept
	l        *quic.Listener
	ch       chan Conn
	tr       *quic.Transport
	done     chan struct{}
	once     sync.Once
	err      error
}

func ListenQUIC(addr string, cert tls.Certificate, alpn string) (*QUICListener, error) {
	return listenQUIC(addr, cert, alpn, nil)
}

// ListenQUICSessions accepts authenticated CDT sessions. Setup is ordered within
// each QUIC connection to preserve lane attachment ordering, but independent
// between clients. The admission budget applies only while setting up a lane.
func ListenQUICSessions(addr string, cert tls.Certificate, alpn string, sh *Shaper, sec *SecretSet, bonds *BondRegistry) (*QUICListener, error) {
	if sec.Len() == 0 {
		return nil, errSecretEmpty
	}
	if bonds == nil {
		bonds = NewBondRegistry()
	}
	return listenQUIC(addr, cert, alpn, &quicSessionAccept{
		shaper: sh, secrets: sec, bonds: bonds,
		setupSlots: make(chan struct{}, quicPendingSetups),
		ready:      make(chan *Session, quicPendingSetups),
	})
}

func listenQUIC(addr string, cert tls.Certificate, alpn string, sessions *quicSessionAccept) (*QUICListener, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := quicUDPConn(uaddr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: c}
	l, err := tr.Listen(cfg, quicConfig())
	if err != nil {
		closeQUICTransport(tr)
		return nil, err
	}
	ql := &QUICListener{l: l, ch: make(chan Conn, 64), tr: tr, done: make(chan struct{}), sessions: sessions}
	go ql.acceptLoop()
	return ql, nil
}

// acceptLoop takes connections and, for each one, keeps pulling streams so that
// a client may open more of them later to widen its session.
func (ql *QUICListener) acceptLoop() {
	for {
		// An idle listener is healthy. Close(), not a 30s idle timeout,
		// is what should end the accept loop.
		c, err := ql.l.Accept(context.Background())
		if err != nil {
			ql.Close()
			return
		}
		go ql.acceptStreams(c)
	}
}

func (ql *QUICListener) acceptStreams(c quic.Connection) {
	owner := &quicOwner{c: c}
	for {
		s, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		lane := owner.lane(s)
		if ql.sessions != nil {
			ql.setupSession(lane)
			continue
		}
		select {
		case ql.ch <- lane:
		case <-ql.done:
			lane.Close()
			return
		default:
			lane.Close()
		}
	}
}

func (ql *QUICListener) setupSession(lane *quicConn) {
	accept := ql.sessions
	select {
	case <-ql.done:
		lane.Close()
		return
	case accept.setupSlots <- struct{}{}:
	default:
		lane.Close()
		return
	}
	defer func() { <-accept.setupSlots }()
	deadline := time.Now().Add(quicSetupTimeout)
	// This includes the CDT key exchange and first authenticated frame, not
	// only the QUIC TLS handshake already completed by the listener.
	lane.s.SetDeadline(deadline)
	session, err := newSessionBonded(lane, accept.shaper, accept.secrets, accept.bonds, deadline, func() {
		lane.s.SetDeadline(time.Time{})
	})
	if err != nil || session == nil {
		return // setup closed on failure; an attachment belongs to its session
	}
	select {
	case <-ql.done:
		session.Close()
	case accept.ready <- session:
	default:
		session.Close()
	}
}

// AcceptSession returns the next authenticated session. Additional bonded lanes
// attach internally and are not returned as separate sessions.
func (ql *QUICListener) AcceptSession() (*Session, error) {
	if ql.sessions == nil {
		return nil, errors.New("cdt: not a QUIC session listener")
	}
	select {
	case <-ql.done:
		return nil, net.ErrClosed
	case s := <-ql.sessions.ready:
		select {
		case <-ql.done:
			s.Close()
			return nil, net.ErrClosed
		default:
			return s, nil
		}
	}
}

func (ql *QUICListener) Addr() net.Addr { return ql.l.Addr() }

func (ql *QUICListener) Close() error {
	ql.once.Do(func() {
		close(ql.done)
		ql.err = errors.Join(ql.l.Close(), closeQUICTransport(ql.tr))
	})
	return ql.err
}

func AcceptQUIC(ql *QUICListener) (Conn, error) {
	if ql.sessions != nil {
		return nil, errors.New("cdt: not a raw QUIC listener")
	}
	select {
	case <-ql.done:
		return nil, net.ErrClosed
	case c := <-ql.ch:
		select {
		case <-ql.done:
			c.Close()
			return nil, net.ErrClosed
		default:
			return c, nil
		}
	}
}

// DialQUICMulti opens n streams on a single QUIC connection and returns them as
// separate Conns. Used as session paths, they give one five-tuple several
// independent ordered lanes, so a loss on one lane does not stall the others.
func DialQUICMulti(addr, sni, alpn string, n int, pin func([][]byte, [][]*x509.Certificate) error) ([]Conn, error) {
	return dialQUICStreams(addr, sni, alpn, n, 15*time.Second, pin)
}

func DialQUIC(addr, sni, alpn string, pin func([][]byte, [][]*x509.Certificate) error) (Conn, error) {
	lanes, err := dialQUICStreams(addr, sni, alpn, 1, 12*time.Second, pin)
	if err != nil {
		return nil, err
	}
	return lanes[0], nil
}

func dialQUICStreams(addr, sni, alpn string, n int, timeout time.Duration, pin func([][]byte, [][]*x509.Certificate) error) ([]Conn, error) {
	if n < 1 {
		n = 1
	}
	cfg := &tls.Config{
		ServerName:            sni,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{alpn},
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pin,
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := quicUDPConn(nil)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: uc}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := tr.Dial(ctx, uaddr, cfg, quicConfig())
	if err != nil {
		closeQUICTransport(tr)
		return nil, err
	}
	owner := &quicOwner{c: c, tr: tr}
	out := make([]Conn, 0, n)
	for i := 0; i < n; i++ {
		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			if len(out) == 0 {
				owner.close()
				return nil, err
			}
			break
		}
		out = append(out, owner.lane(s))
	}
	return out, nil
}
