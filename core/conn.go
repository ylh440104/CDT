package cdt

import (
	"bufio"
	"io"
	"net"
	"time"
)

type Conn interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	Ping() error
}

type wsStream struct {
	w   *WSConn
	buf []byte
}

func NewWSStream(w *WSConn) Conn {
	return &wsStream{w: w}
}

func (s *wsStream) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		m, err := s.w.ReadMessage()
		if err != nil {
			return 0, err
		}
		s.buf = m
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *wsStream) Write(p []byte) (int, error) {
	if err := s.w.WriteMessage(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *wsStream) Close() error {
	return s.w.Close()
}

func (s *wsStream) SetReadDeadline(t time.Time) error {
	return s.w.SetReadDeadline(t)
}

func (s *wsStream) Ping() error {
	return s.w.WriteControl(opPing, nil)
}

type PeekConn struct {
	*bufio.Reader
	net.Conn
}

func (p *PeekConn) Read(b []byte) (int, error) {
	return p.Reader.Read(b)
}
