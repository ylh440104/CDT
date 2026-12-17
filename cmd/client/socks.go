package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"

	"cdt/core"
)

type readConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *readConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *readConn) CloseWrite() error {
	if tc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return tc.CloseWrite()
	}
	return errors.New("cdt: TCP half-close is not supported")
}

func readAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	}
	return "", errors.New("cdt: bad atyp")
}

func handleSocks(c net.Conn, t *tunnel) {
	handleSocksSetup(c, t, nil)
}

func handleSocksSetup(c net.Conn, t *tunnel, setup *ownedSOCKSLease) {
	br := bufio.NewReader(c)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 5 {
		return
	}
	var methods []byte
	if n := int(hdr[1]); n > 0 {
		methods = make([]byte, n)
		if _, err := io.ReadFull(br, methods); err != nil {
			return
		}
	}
	if t.socksUser != "" {
		if !hasMethod(methods, 2) {
			c.Write([]byte{5, 0xFF})
			return
		}
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return
		}
		if !checkSocksAuth(br, c, t.socksUser, t.socksPass) {
			return
		}
	} else {
		if setup != nil && !hasMethod(methods, 0) {
			c.Write([]byte{5, 0xFF})
			return
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return
		}
	}
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	if req[0] != 5 {
		return
	}
	host, err := readAddr(br, req[3])
	if err != nil {
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))
	// The local request is parsed and (when configured) authenticated.
	// Do not hold the setup lease or its deadline while dialing or relaying.
	if setup != nil && (req[1] == 1 || req[1] == 3) {
		if err := setup.ready(); err != nil {
			return
		}
	}
	switch req[1] {
	case 3:
		handleUDPAssociate(c, t)
		return
	case 1:
	default:
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	conn, err := t.openConn(addr)
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		conn.Close()
		return
	}
	cdt.Bridge(&readConn{Conn: c, r: br}, conn)
}

func hasMethod(m []byte, want byte) bool {
	for _, b := range m {
		if b == want {
			return true
		}
	}
	return false
}

func checkSocksAuth(br *bufio.Reader, c net.Conn, user, pass string) bool {
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		return false
	}
	u := make([]byte, int(h[1]))
	if _, err := io.ReadFull(br, u); err != nil {
		return false
	}
	pl := make([]byte, 1)
	if _, err := io.ReadFull(br, pl); err != nil {
		return false
	}
	p := make([]byte, int(pl[0]))
	if _, err := io.ReadFull(br, p); err != nil {
		return false
	}
	ok := subtle.ConstantTimeCompare(u, []byte(user)) == 1 && subtle.ConstantTimeCompare(p, []byte(pass)) == 1
	if !ok {
		c.Write([]byte{1, 1})
		return false
	}
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return false
	}
	return true
}
