package tun2socks

import (
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	socksVer   = 5
	cmdConnect = 1
	cmdUDP     = 3
)

type SocksDialer struct {
	Addr    string
	Timeout time.Duration
}

func (d *SocksDialer) timeout() time.Duration {
	if d.Timeout <= 0 {
		return 10 * time.Second
	}
	return d.Timeout
}

func (d *SocksDialer) handshake(c net.Conn) error {
	if _, err := c.Write([]byte{socksVer, 1, 0}); err != nil {
		return err
	}
	var r [2]byte
	if _, err := readFull(c, r[:]); err != nil {
		return err
	}
	if r[0] != socksVer || r[1] != 0 {
		return errAuth
	}
	return nil
}

func encodeAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append([]byte{1}, v4...)
		} else {
			out = append([]byte{4}, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errAddr
		}
		out = append([]byte{3, byte(len(host))}, host...)
	}
	return append(out, byte(port>>8), byte(port)), nil
}

func (d *SocksDialer) DialTCP(addr string) (io.ReadWriteCloser, error) {
	c, err := net.DialTimeout("tcp", d.Addr, d.timeout())
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(d.timeout()))
	if err := d.handshake(c); err != nil {
		c.Close()
		return nil, err
	}
	a, err := encodeAddr(addr)
	if err != nil {
		c.Close()
		return nil, err
	}
	if _, err := c.Write(append([]byte{socksVer, cmdConnect, 0}, a...)); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := readReply(c); err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

func (d *SocksDialer) DialUDP(addr string) (io.ReadWriteCloser, error) {
	c, err := net.DialTimeout("tcp", d.Addr, d.timeout())
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(d.timeout()))
	if err := d.handshake(c); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := c.Write([]byte{socksVer, cmdUDP, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		c.Close()
		return nil, err
	}
	relay, err := readReply(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	u, err := net.Dial("udp", relay)
	if err != nil {
		c.Close()
		return nil, err
	}
	hdr, err := encodeAddr(addr)
	if err != nil {
		u.Close()
		c.Close()
		return nil, err
	}
	return &udpConn{ctrl: c, conn: u, hdr: append([]byte{0, 0, 0}, hdr...)}, nil
}

type udpConn struct {
	ctrl   net.Conn
	conn   net.Conn
	hdr    []byte
	mu     sync.Mutex
	closed bool
}

func (u *udpConn) Write(p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	buf := make([]byte, 0, len(u.hdr)+len(p))
	buf = append(buf, u.hdr...)
	buf = append(buf, p...)
	if _, err := u.conn.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *udpConn) Read(p []byte) (int, error) {
	buf := make([]byte, 65535)
	for {
		n, err := u.conn.Read(buf)
		if err != nil {
			return 0, err
		}
		payload, ok := stripUDPHeader(buf[:n])
		if !ok {
			continue
		}
		copy(p, payload)
		return len(payload), nil
	}
}

func (u *udpConn) Close() error {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	u.mu.Unlock()
	u.conn.Close()
	return u.ctrl.Close()
}

func stripUDPHeader(b []byte) ([]byte, bool) {
	if len(b) < 4 || b[2] != 0 {
		return nil, false
	}
	p := b[4:]
	switch b[3] {
	case 1:
		if len(p) < 6 {
			return nil, false
		}
		return p[6:], true
	case 4:
		if len(p) < 18 {
			return nil, false
		}
		return p[18:], true
	case 3:
		if len(p) < 1 || len(p) < 1+int(p[0])+2 {
			return nil, false
		}
		return p[1+int(p[0])+2:], true
	}
	return nil, false
}

func readReply(c net.Conn) (string, error) {
	var h [4]byte
	if _, err := readFull(c, h[:]); err != nil {
		return "", err
	}
	if h[0] != socksVer || h[1] != 0 {
		return "", errReply
	}
	var host string
	switch h[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := readFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := readFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		var l [1]byte
		if _, err := readFull(c, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := readFull(c, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", errReply
	}
	var pb [2]byte
	if _, err := readFull(c, pb[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(pb[0])<<8|int(pb[1]))), nil
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		if m > 0 {
			n += m
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

var (
	errAuth  = errString("socks: auth rejected")
	errReply = errString("socks: bad reply")
	errAddr  = errString("socks: bad address")
)

type errString string

func (e errString) Error() string { return string(e) }
