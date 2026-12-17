package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"cdt/core"
)

// A SOCKS UDP association is tied to its TCP client and has a bounded table.
const maxUDPAssociationTargets = 64

type udpRelay struct {
	t       *tunnel
	uc      *net.UDPConn
	mu      sync.Mutex
	streams map[string]*cdt.Stream
	peer    netip.Addr
	client  netip.AddrPort
	closed  bool
}

func buildUDPHeader(addr string) []byte {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil
	}
	out := []byte{0, 0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out[3] = 1
			out = append(out, v4...)
		} else {
			out[3] = 4
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil
		}
		out[3] = 3
		out = append(out, byte(len(host)))
		out = append(out, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(out, pb[:]...)
}

func parseUDPHeader(b []byte) (string, []byte, bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return "", nil, false
	}
	atyp := b[3]
	p := b[4:]
	var host string
	switch atyp {
	case 1:
		if len(p) < 4 {
			return "", nil, false
		}
		host = net.IP(p[:4]).String()
		p = p[4:]
	case 4:
		if len(p) < 16 {
			return "", nil, false
		}
		host = net.IP(p[:16]).String()
		p = p[16:]
	case 3:
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return "", nil, false
		}
		host = string(p[1 : 1+p[0]])
		p = p[1+int(p[0]):]
	default:
		return "", nil, false
	}
	if len(p) < 2 {
		return "", nil, false
	}
	port := binary.BigEndian.Uint16(p[:2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), p[2:], true
}

func handleUDPAssociate(c net.Conn, t *tunnel) {
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	ip, ok := netip.AddrFromSlice(peer.IP)
	if !ok {
		return
	}
	ip = ip.Unmap()
	bind := net.IPv4(127, 0, 0, 1)
	if ip.Is6() {
		bind = net.IPv6loopback
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: bind})
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer uc.Close()
	rep := buildUDPHeader(uc.LocalAddr().String())
	if len(rep) == 0 {
		return
	}
	rep[0] = 5
	if _, err := c.Write(rep); err != nil {
		return
	}
	r := &udpRelay{t: t, uc: uc, peer: ip, streams: make(map[string]*cdt.Stream)}
	go r.readFromClient()
	io.Copy(io.Discard, c)
	r.close()
}

func (r *udpRelay) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	streams := r.streams
	r.streams = nil
	r.mu.Unlock()
	r.uc.Close()
	for _, st := range streams {
		st.Close()
	}
}

func (r *udpRelay) clientAddr() netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.client
}

func (r *udpRelay) acceptSource(from netip.AddrPort) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if r.closed || !from.IsValid() || from.Addr() != r.peer {
		return false
	}
	if !r.client.IsValid() {
		r.client = from
	}
	return from == r.client
}

func (r *udpRelay) stream(addr string) *cdt.Stream {
	r.mu.Lock()
	st := r.streams[addr]
	canOpen := !r.closed && len(r.streams) < maxUDPAssociationTargets
	r.mu.Unlock()
	if st != nil || !canOpen {
		return st
	}
	// readFromClient is the sole opener. A slow dial must not hold mu
	// and delay shutdown or replies for existing destinations.
	s, err := r.t.get()
	if err != nil {
		return nil
	}
	st, err = s.OpenStream([]byte("udp://" + addr))
	if err != nil {
		return nil
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		st.Close()
		return nil
	}
	r.streams[addr] = st
	r.mu.Unlock()
	go r.pump(addr, st)
	return st
}

func (r *udpRelay) forget(addr string, st *cdt.Stream) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.streams[addr] == st {
		delete(r.streams, addr)
	}
}

func (r *udpRelay) readFromClient() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.uc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		addr, payload, ok := parseUDPHeader(buf[:n])
		if !ok || !r.acceptSource(from) {
			continue
		}
		st := r.stream(addr)
		if st == nil {
			continue
		}
		if err := st.WritePacket(payload); err != nil {
			r.forget(addr, st)
			st.Close()
		}
	}
}

func (r *udpRelay) pump(addr string, st *cdt.Stream) {
	defer st.Close()
	defer r.forget(addr, st)
	hdr := buildUDPHeader(addr)
	if hdr == nil {
		return
	}
	out := hdr
	for {
		p, err := st.ReadPacket()
		if err != nil {
			return
		}
		to := r.clientAddr()
		if !to.IsValid() {
			return
		}
		out = append(out[:len(hdr)], p...)
		if _, err := r.uc.WriteToUDPAddrPort(out, to); err != nil {
			return
		}
	}
}
