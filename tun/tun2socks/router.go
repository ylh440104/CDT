package tun2socks

import (
	"io"
	"net"
	"time"
)

type Router struct {
	Dialer Dialer
	Rules  *Rules
}

func (r *Router) direct(addr string) bool {
	if r.Rules == nil {
		return false
	}
	return r.Rules.Decide(addr) == Direct
}

func (r *Router) DialTCP(addr string) (io.ReadWriteCloser, error) {
	if r.direct(addr) {
		return net.DialTimeout("tcp", addr, 10*time.Second)
	}
	return r.Dialer.DialTCP(addr)
}

func (r *Router) DialUDP(addr string) (io.ReadWriteCloser, error) {
	if r.direct(addr) {
		c, err := net.DialTimeout("udp", addr, 10*time.Second)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return r.Dialer.DialUDP(addr)
}
