package cdt

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultOwnedSessionRelays  = 64
	DefaultOwnedListenerRelays = 512
	MaxOwnedSessionRelays      = 1024
	MaxOwnedListenerRelays     = 4096
	ownedDialTimeout           = 10 * time.Second
)

var errOwnedRelayBudget = errors.New("cdt: dedicated TLS requires 1 <= -tls-max-session-relays <= 1024, 1 <= -tls-max-relays <= 4096 and session limit <= listener limit")
var errOwnedTarget = errors.New("cdt: invalid dedicated TLS target")

// OwnedRelayBudget is shared by sessions on one dedicated TLS listener.
type OwnedRelayBudget struct {
	total      chan struct{}
	perSession int
}
type ownedRelayPermit struct {
	whole, here chan struct{}
	done        sync.Once
}

func NewOwnedRelayBudget(perSession, total int) (*OwnedRelayBudget, error) {
	if perSession < 1 || perSession > MaxOwnedSessionRelays || total < perSession || total > MaxOwnedListenerRelays {
		return nil, errOwnedRelayBudget
	}
	return &OwnedRelayBudget{total: make(chan struct{}, total), perSession: perSession}, nil
}

func (g *OwnedRelayBudget) acquire(here chan struct{}) *ownedRelayPermit {
	select {
	case here <- struct{}{}:
	default:
		return nil
	}
	select {
	case g.total <- struct{}{}:
	default:
		<-here
		return nil
	}
	return &ownedRelayPermit{whole: g.total, here: here}
}

func (p *ownedRelayPermit) release() {
	p.done.Do(func() { <-p.whole; <-p.here })
}

func (g *OwnedRelayBudget) start(here chan struct{}, w *sync.WaitGroup, run func()) bool {
	p := g.acquire(here)
	if p == nil {
		return false
	}
	w.Add(1)
	go func() { defer w.Done(); defer p.release(); run() }()
	return true
}

// Relay blocks until this dedicated server session's forwarding work is done.
// A refused OPEN still uses the protocol's ordinary stream close.
func (g *OwnedRelayBudget) Relay(s *Session) {
	if !s.ownedServer {
		s.Close()
		return
	}
	here := make(chan struct{}, g.perSession)
	ctx, cancel := context.WithCancel(context.Background())
	var w sync.WaitGroup
	defer func() { cancel(); w.Wait() }()
	for {
		st, err := s.AcceptStream()
		if err != nil {
			return
		}
		if !g.start(here, &w, func() {
			defer st.Close()
			relayOwnedOne(ctx, st)
		}) {
			st.Close()
		}
	}
}

// Explicit owned clients open ordinary SOCKS TCP and UDP, not split routes.
// A parsed address is not an egress policy: existing TCP/UDP targets are
// still resolved/routed normally by the operator's DNS and network.
func ownedTarget(address string) (string, string, error) {
	network := "tcp"
	if value, ok := strings.CutPrefix(address, "udp://"); ok {
		network, address = "udp", value
	}
	if strings.Contains(address, "|") || len(address) > 1024 {
		return "", "", errOwnedTarget
	}
	host, port, err := net.SplitHostPort(address)
	value, numerr := strconv.ParseUint(port, 10, 16)
	if err != nil || numerr != nil || host == "" || value == 0 {
		return "", "", errOwnedTarget
	}
	return network, address, nil
}

func ownedConnect(ctx context.Context, address string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	network, target, err := ownedTarget(address)
	if err != nil {
		return nil, err
	}
	bounded, stop := context.WithTimeout(ctx, ownedDialTimeout)
	defer stop()
	return dial(bounded, network, target)
}

func relayOwnedOne(ctx context.Context, st *Stream) {
	// If this stream or carrier closed while queued, do not start a dial.
	select {
	case <-st.done:
		return
	case <-st.s.closed:
		return
	default:
	}
	address := string(st.Open())
	n, err := ownedConnect(ctx, address, (&net.Dialer{}).DialContext)
	if err != nil {
		return
	}
	defer n.Close()
	select {
	case <-st.done:
		return
	case <-st.s.closed:
		return
	default:
	}
	if !strings.HasPrefix(address, "udp://") {
		Bridge(st, n)
		return
	}
	relayOwnedDatagrams(st, n)
}

func relayOwnedDatagrams(st *Stream, n net.Conn) {
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		defer st.Close()
		defer n.Close()
		buf := make([]byte, 65535)
		for {
			nr, err := n.Read(buf)
			if err != nil {
				return
			}
			if err = st.WritePacket(buf[:nr]); err != nil {
				return
			}
		}
	}()
	defer func() { n.Close(); st.Close(); <-joined }()
	for {
		p, err := st.ReadPacket()
		if err != nil {
			return
		}
		if _, err := n.Write(p); err != nil {
			return
		}
	}
}

// Return true if already shut down or the usual close can immediately be
// placed in the single writer's queue. This does not create an extra writer.
func (s *Session) enqueueOwnedClose(st *Stream) bool {
	select {
	case <-s.closed:
		return true
	default:
	}
	out := outFrame{plain: encodeFrame(frame{typ: tClose, sid: st.id}), stream: st}
	select {
	case s.sendCh <- out:
		return true
	case <-s.closed:
		return true
	default:
		return false
	}
}

func (s *Session) abortOwnedQueue() {
	if c, ok := s.conn.(tlsStream); ok {
		c.NetConn().Close()
	}
	// Do not keep a carrier with unknown stream-close state usable.
	s.Close()
}
