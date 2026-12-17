package cdt

import (
	"errors"
	"net"
	"time"
)

// ErrSCTPUnsupported is returned on platforms without a kernel SCTP stack.
// Android kernels normally ship without it, so the client falls back to
// another transport instead of failing at start-up.
var ErrSCTPUnsupported = errors.New("cdt: SCTP is not available on this platform")

// SCTP uses IP protocol 132. It is a message oriented transport with native
// multi-streaming: a loss on one stream does not block the others, and it is
// not subject to the TCP congestion-control behaviour that operators shape.
const ipprotoSCTP = 132

// SCTPListener wraps the platform listener so the accept loop looks the same
// on every platform that has a stack.
type SCTPListener struct {
	l net.Listener
}

// Accept returns the next association as a Conn.
func (l *SCTPListener) Accept() (Conn, error) {
	c, err := l.l.Accept()
	if err != nil {
		return nil, err
	}
	return sctpConn{c}, nil
}

// Close stops the listener.
func (l *SCTPListener) Close() error { return l.l.Close() }

// Addr reports the bound address.
func (l *SCTPListener) Addr() net.Addr { return l.l.Addr() }

// sctpConn adapts a net.Conn to the Conn interface. SCTP heartbeats are
// handled by the kernel, so Ping has nothing to do.
type sctpConn struct {
	net.Conn
}

func (c sctpConn) Ping() error { return nil }

// sctpDialTimeout is used when a caller passes a non-positive timeout.
const sctpDialTimeout = 10 * time.Second
