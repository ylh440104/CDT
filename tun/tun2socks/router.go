package tun2socks

import (
	"io"
	"net"
	"time"
)

// Router wraps a Dialer and sends matched destinations straight to the
// network. With rules == nil it behaves as global mode (everything through the
// tunnel).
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

// DialTCP connects directly or through the tunnel.
func (r *Router) DialTCP(addr string) (io.ReadWriteCloser, error) {
	if r.direct(addr) {
		return net.DialTimeout("tcp", addr, 10*time.Second)
	}
	return r.Dialer.DialTCP(addr)
}

// DialUDP connects directly or through the tunnel.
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
