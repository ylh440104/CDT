package cdt

import (
	"errors"
	"net"
	"time"
)

var ErrSCTPUnsupported = errors.New("cdt: SCTP is not available on this platform")

const ipprotoSCTP = 132

type SCTPListener struct {
	l net.Listener
}

func (l *SCTPListener) Accept() (Conn, error) {
	c, err := l.l.Accept()
	if err != nil {
		return nil, err
	}
	return sctpConn{c}, nil
}

func (l *SCTPListener) Close() error { return l.l.Close() }

func (l *SCTPListener) Addr() net.Addr { return l.l.Addr() }

type sctpConn struct {
	net.Conn
}

func (c sctpConn) Ping() error { return nil }

const sctpDialTimeout = 10 * time.Second
