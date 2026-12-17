package cdt

import (
	"errors"
	"net"
)

const maxHello = 4096

var (
	errNotTLS   = errors.New("cdt: not a tls handshake")
	errBadHello = errors.New("cdt: bad client hello")
)

func ReadHello(c net.Conn) ([]byte, error) {
	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)
	for {
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			return buf, err
		}
		_, _, need, perr := ParseClientHello(buf)
		if perr != nil {
			return buf, perr
		}
		if need == 0 {
			return buf, nil
		}
		if len(buf) >= maxHello {
			return buf, errBadHello
		}
	}
}

func ParseClientHello(b []byte) (string, []byte, int, error) {
	if len(b) < 5 {
		return "", nil, 5, nil
	}
	if b[0] != 22 {
		return "", nil, 0, errNotTLS
	}
	rl := int(b[3])<<8 | int(b[4])
	if rl <= 0 || rl > maxHello {
		return "", nil, 0, errBadHello
	}
	total := 5 + rl
	if len(b) < total {
		return "", nil, total, nil
	}
	rec := b[5:total]
	if len(rec) < 4 {
		return "", nil, 0, errBadHello
	}
	if rec[0] != 1 {
		return "", nil, 0, errNotTLS
	}
	hl := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	if 4+hl > len(rec) {
		return "", nil, 0, errBadHello
	}
	p := rec[4 : 4+hl]
	if len(p) < 34 {
		return "", nil, 0, errBadHello
	}
	p = p[34:]
	sidLen := int(p[0])
	if sidLen > 32 || len(p) < 1+sidLen {
		return "", nil, 0, errBadHello
	}
	sid := p[1 : 1+sidLen]
	p = p[1+sidLen:]
	if len(p) < 2 {
		return "", nil, 0, errBadHello
	}
	cs := int(p[0])<<8 | int(p[1])
	if len(p) < 2+cs {
		return "", nil, 0, errBadHello
	}
	p = p[2+cs:]
	if len(p) < 1 {
		return "", nil, 0, errBadHello
	}
	cm := int(p[0])
	if len(p) < 1+cm {
		return "", nil, 0, errBadHello
	}
	p = p[1+cm:]
	if len(p) < 2 {
		return "", sid, 0, nil
	}
	el := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if el > len(p) {
		return "", nil, 0, errBadHello
	}
	p = p[:el]
	sni := ""
	for len(p) >= 4 {
		et := int(p[0])<<8 | int(p[1])
		ln := int(p[2])<<8 | int(p[3])
		p = p[4:]
		if ln > len(p) {
			break
		}
		if et == 0 {
			d := p[:ln]
			if len(d) >= 5 {
				nl := int(d[3])<<8 | int(d[4])
				if 5+nl <= len(d) {
					sni = string(d[5 : 5+nl])
				}
			}
		}
		p = p[ln:]
	}
	return sni, sid, 0, nil
}

type PrefixConn struct {
	net.Conn
	Pre []byte
}

func (p *PrefixConn) Read(b []byte) (int, error) {
	if len(p.Pre) > 0 {
		n := copy(b, p.Pre)
		p.Pre = p.Pre[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
