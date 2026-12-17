package cdt

import (
	"io"
	"net"
	"sync"
	"time"
)

type pairEntry struct {
	key   string
	mu    sync.Mutex
	conn  net.Conn
	up    *Stream
	ready chan struct{}
	once  sync.Once
}

var pairTable = struct {
	sync.Mutex
	m map[string]*pairEntry
}{m: map[string]*pairEntry{}}

func pairFor(key string) *pairEntry {
	pairTable.Lock()
	defer pairTable.Unlock()
	e := pairTable.m[key]
	if e == nil {
		e = &pairEntry{key: key, ready: make(chan struct{})}
		pairTable.m[key] = e
	}
	return e
}

func dropPair(key string, e *pairEntry) {
	pairTable.Lock()
	if pairTable.m[key] == e {
		delete(pairTable.m, key)
	}
	pairTable.Unlock()
}

func (e *pairEntry) close() {
	e.once.Do(func() {
		e.mu.Lock()
		c := e.conn
		up := e.up
		e.mu.Unlock()
		if up != nil {
			up.Close()
		}
		if c != nil {
			c.Close()
		}
	})
}

func relayDown(st *Stream, key, addr string) {
	e := pairFor(key)
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		dropPair(key, e)
		return
	}
	e.mu.Lock()
	e.conn = c
	e.mu.Unlock()
	close(e.ready)
	io.Copy(st, c)
	e.close()
	dropPair(key, e)
}

func relayUp(st *Stream, key string) {
	e := pairFor(key)
	select {
	case <-e.ready:
	case <-time.After(300 * time.Millisecond):
		if PeerAddr != "" {
			dropPair(key, e)
			relayUpPeer(st, key)
			return
		}
		select {
		case <-e.ready:
		case <-time.After(9 * time.Second):
			dropPair(key, e)
			return
		}
	}
	e.mu.Lock()
	c := e.conn
	e.up = st
	e.mu.Unlock()
	if c == nil {
		return
	}
	io.Copy(c, st)
	e.close()
	dropPair(key, e)
}
