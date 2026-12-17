package redir

import (
	"io"
	"log"
	"net"
	"sync"
	"time"

	"cdt/route"
)

type Server struct {
	Listen string
	Socks  *Socks
	Rules  *route.Rules
	Log    *log.Logger
}

func (s *Server) Run() error {
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	dst, err := OriginalDst(tcp)
	if err != nil {
		if s.Log != nil {
			s.Log.Printf("redir: original dst: %v", err)
		}
		return
	}
	var up net.Conn
	if s.Rules != nil && s.Rules.DecideHost(dst) == route.Direct {
		up, err = net.DialTimeout("tcp", dst, 10*time.Second)
	} else {
		up, err = s.Socks.Dial(dst)
	}
	if err != nil {
		if s.Log != nil {
			s.Log.Printf("redir: %s: %v", dst, err)
		}
		return
	}
	bridge(c, up)
}

func bridge(a net.Conn, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	a.Close()
	b.Close()
	<-done
}

type Counter struct {
	mu sync.Mutex
	n  int
}

func (c *Counter) Add() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return c.n
}
