package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"cdt/core"
)

type splitAddr string

func (a splitAddr) Network() string { return "split" }
func (a splitAddr) String() string  { return string(a) }

type splitConn struct {
	down *cdt.Stream
	up   *cdt.Stream
	once sync.Once
}

func (s *splitConn) Read(p []byte) (int, error) {
	return s.down.Read(p)
}

func (s *splitConn) Write(p []byte) (int, error) {
	return s.up.Write(p)
}

func (s *splitConn) Close() error {
	s.once.Do(func() {
		s.up.Close()
		s.down.Close()
	})
	return nil
}

func (s *splitConn) LocalAddr() net.Addr              { return splitAddr("split") }
func (s *splitConn) RemoteAddr() net.Addr             { return splitAddr("split") }
func (s *splitConn) SetDeadline(time.Time) error      { return nil }
func (s *splitConn) SetReadDeadline(time.Time) error  { return nil }
func (s *splitConn) SetWriteDeadline(time.Time) error { return nil }

func newPairKey() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (t *tunnel) openStream(payload string) (*cdt.Stream, error) {
	s, err := t.get()
	if err != nil {
		return nil, err
	}
	return s.OpenStream([]byte(payload))
}

func (t *tunnel) openConn(addr string) (io.ReadWriteCloser, error) {
	if t.cfg.noReuse {
		return t.openFresh(addr)
	}
	if t.up == nil {
		return t.openStream(addr)
	}
	key := newPairKey()
	down, err := t.openStream("d|" + key + "|" + addr)
	if err != nil {
		return nil, err
	}
	up, err := t.up.openStream("u|" + key)
	if err != nil {
		down.Close()
		return nil, err
	}
	return &splitConn{down: down, up: up}, nil
}

func (t *tunnel) upstreamOf() *tunnel {
	if t == nil {
		return nil
	}
	return t.up
}

type freshConn struct {
	st *cdt.Stream
	s  *cdt.Session
}

func (f *freshConn) Read(p []byte) (int, error)  { return f.st.Read(p) }
func (f *freshConn) Write(p []byte) (int, error) { return f.st.Write(p) }

func (f *freshConn) CloseWrite() error              { return f.st.CloseWriteAndWait() }
func (f *freshConn) HalfCloseDone() <-chan struct{} { return f.st.HalfCloseDone() }

func (f *freshConn) Close() error {
	err := f.st.Close()
	f.s.Close()
	return err
}

type freshSplit struct {
	down *cdt.Stream
	up   *cdt.Stream
	a    *cdt.Session
	b    *cdt.Session
}

func (f *freshSplit) Read(p []byte) (int, error)  { return f.down.Read(p) }
func (f *freshSplit) Write(p []byte) (int, error) { return f.up.Write(p) }

func (f *freshSplit) Close() error {
	err := f.down.Close()
	f.up.Close()
	f.a.Close()
	f.b.Close()
	return err
}

func (t *tunnel) dialFresh(server string) (*cdt.Session, error) {
	s, err := t.dial(server)
	if err != nil {
		t.markFail(server)
		return nil, err
	}
	t.markOK(server, 0)
	return s, nil
}

func (t *tunnel) openFresh(addr string) (io.ReadWriteCloser, error) {
	ep := t.pickEndpoint()
	if ep == "" {
		return nil, errors.New("cdt: no endpoint")
	}
	s, err := t.dialFresh(ep)
	if err != nil {
		return nil, err
	}
	if t.up == nil {
		st, serr := s.OpenStream([]byte(addr))
		if serr != nil {
			s.Close()
			return nil, serr
		}
		return &freshConn{st: st, s: s}, nil
	}
	key := newPairKey()
	down, derr := s.OpenStream([]byte("d|" + key + "|" + addr))
	if derr != nil {
		s.Close()
		return nil, derr
	}
	uep := t.up.pickEndpoint()
	if uep == "" {
		down.Close()
		s.Close()
		return nil, errors.New("cdt: no upstream endpoint")
	}
	us, uerr := t.up.dialFresh(uep)
	if uerr != nil {
		down.Close()
		s.Close()
		return nil, uerr
	}
	up, serr := us.OpenStream([]byte("u|" + key))
	if serr != nil {
		down.Close()
		us.Close()
		s.Close()
		return nil, serr
	}
	return &freshSplit{down: down, up: up, a: s, b: us}, nil
}

func (f *freshConn) CopyTo(w io.Writer) (int64, error) { return f.st.CopyTo(w) }

func (f *freshConn) CopyFrom(r io.Reader) (int64, error) { return f.st.CopyFrom(r) }
