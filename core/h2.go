package cdt

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	h2Data         = 0
	h2Headers      = 1
	h2Settings     = 4
	h2Ping         = 6
	h2GoAway       = 7
	h2WindowUpdate = 8

	h2FlagAck       = 1
	h2FlagEndStream = 1

	h2Preface     = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	h2MaxData     = 16384
	h2SendTimeout = 30 * time.Second
)

var errH2 = errors.New("cdt: h2 protocol error")

type h2Conn struct {
	c        net.Conn
	br       *bufio.Reader
	wmu      sync.Mutex
	wbuf     []byte // reused under wmu
	mu       sync.Mutex
	rbuf     []byte
	rframe   []byte // read-only until rbuf has drained
	used     int32
	sendWin  int64
	winReady chan struct{} // non-nil only while a writer is waiting
	closed   bool
	streamID uint32
	eof      bool
}

func settingsPayload() []byte {
	params := [][2]uint32{{1, 65536}, {2, 0}, {4, 6291456}, {6, 262144}}
	b := make([]byte, 0, 6*len(params))
	for _, p := range params {
		var t [6]byte
		binary.BigEndian.PutUint16(t[:], uint16(p[0]))
		binary.BigEndian.PutUint32(t[2:], p[1])
		b = append(b, t[:]...)
	}
	return b
}

const h2InitWin = 6291456

func u32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v&0x7fffffff)
	return b[:]
}

func encodeHeaders(kv [][2]string) []byte {
	var out []byte
	for _, p := range kv {
		out = append(out, 0x00)
		out = append(out, byte(len(p[0])))
		out = append(out, p[0]...)
		out = append(out, byte(len(p[1])))
		out = append(out, p[1]...)
	}
	return out
}

func decodeHeaders(b []byte) (map[string]string, error) {
	out := make(map[string]string, 8)
	for len(b) > 0 {
		if b[0]&0x80 != 0 || b[0] != 0x00 {
			return nil, errH2
		}
		b = b[1:]
		if len(b) < 1 {
			return nil, errH2
		}
		n := int(b[0])
		b = b[1:]
		if len(b) < n {
			return nil, errH2
		}
		name := string(b[:n])
		b = b[n:]
		if len(b) < 1 {
			return nil, errH2
		}
		m := int(b[0])
		b = b[1:]
		if len(b) < m {
			return nil, errH2
		}
		out[name] = string(b[:m])
		b = b[m:]
	}
	return out, nil
}

func (h *h2Conn) writeFrame(typ, flags byte, sid uint32, p []byte) error {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	size := 9 + len(p)
	if cap(h.wbuf) < size {
		h.wbuf = make([]byte, size)
	}
	buf := h.wbuf[:size]
	buf[0] = byte(len(p) >> 16)
	buf[1] = byte(len(p) >> 8)
	buf[2] = byte(len(p))
	buf[3] = typ
	buf[4] = flags
	binary.BigEndian.PutUint32(buf[5:], sid&0x7fffffff)
	copy(buf[9:], p)
	n, err := h.c.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func (h *h2Conn) readFrame() (byte, byte, uint32, []byte, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(h.br, hdr[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	l := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	typ := hdr[3]
	flags := hdr[4]
	sid := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
	if l > 1<<20 {
		return 0, 0, 0, nil, errH2
	}
	var p []byte
	if l <= 64<<10 {
		if cap(h.rframe) < l {
			h.rframe = make([]byte, min(64<<10, max(l, 2*cap(h.rframe))))
		}
		p = h.rframe[:l]
	} else {
		p = make([]byte, l)
	}
	if l > 0 {
		if _, err := io.ReadFull(h.br, p); err != nil {
			return 0, 0, 0, nil, err
		}
	}
	return typ, flags, sid, p, nil
}

func (h *h2Conn) applySettings(p []byte) {
	for i := 0; i+6 <= len(p); i += 6 {
		id := binary.BigEndian.Uint16(p[i:])
		v := binary.BigEndian.Uint32(p[i+2:])
		if id == 4 {
			h.mu.Lock()
			h.sendWin = int64(v)
			h.signalWriterLocked()
			h.mu.Unlock()
		}
	}
}

func (h *h2Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(h.rbuf) == 0 {
		if h.eof {
			return 0, io.EOF
		}
		typ, flags, sid, pl, err := h.readFrame()
		if err != nil {
			return 0, err
		}
		switch typ {
		case h2Settings:
			if flags&h2FlagAck == 0 {
				if len(pl) > 0 {
					h.applySettings(pl)
				}
				h.writeFrame(h2Settings, h2FlagAck, 0, nil)
			}
		case h2Ping:
			if flags&h2FlagAck == 0 {
				h.writeFrame(h2Ping, h2FlagAck, 0, pl)
			}
		case h2WindowUpdate:
			if len(pl) >= 4 {
				inc := int64(binary.BigEndian.Uint32(pl[:]) & 0x7fffffff)
				h.mu.Lock()
				h.sendWin += inc
				h.signalWriterLocked()
				h.mu.Unlock()
			}
		case h2Headers:
			if flags&h2FlagEndStream != 0 {
				h.eof = true
			}
		case h2Data:
			if len(pl) > 0 {
				h.rbuf = pl
				h.used += int32(len(pl))
				if h.used >= h2InitWin/2 {
					n := uint32(h.used)
					h.used = 0
					h.writeFrame(h2WindowUpdate, 0, 0, u32(n))
					h.writeFrame(h2WindowUpdate, 0, sid, u32(n))
				}
			}
			if flags&h2FlagEndStream != 0 {
				h.eof = true
			}
		case h2GoAway:
			h.eof = true
		}
		if h.eof && len(h.rbuf) == 0 {
			return 0, io.EOF
		}
	}
	n := copy(p, h.rbuf)
	h.rbuf = h.rbuf[n:]
	pipeAdd(&pipeTransport, n)
	return n, nil
}

// signalWriterLocked wakes all listeners; they recheck credit under mu.
func (h *h2Conn) signalWriterLocked() {
	if h.winReady != nil {
		close(h.winReady)
		h.winReady = nil
	}
}

func (h *h2Conn) reserveSend(n int) error {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return net.ErrClosed
		}
		if h.sendWin >= int64(n) {
			h.sendWin -= int64(n)
			h.mu.Unlock()
			return nil
		}
		if h.winReady == nil {
			h.winReady = make(chan struct{})
		}
		ready := h.winReady
		h.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(h2SendTimeout)
		}
		select {
		case <-ready:
		case <-timer.C:
			return errH2
		}
	}
}

func (h *h2Conn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), h2MaxData)
		if err := h.reserveSend(n); err != nil {
			return total, err
		}
		if err := h.writeFrame(h2Data, 0, h.streamID, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (h *h2Conn) Ping() error {
	return h.writeFrame(h2Ping, 0, 0, make([]byte, 8))
}

func (h *h2Conn) SetReadDeadline(t time.Time) error {
	return h.c.SetReadDeadline(t)
}

func (h *h2Conn) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.signalWriterLocked()
	h.mu.Unlock()
	// Don't acquire wmu: a stalled writer can already be waiting on the
	// underlying connection. Closing the transport aborts blocked I/O.
	return h.c.Close()
}

func DialH2(c net.Conn, host, path string) (Conn, error) {
	h := &h2Conn{c: c, br: bufio.NewReaderSize(c, 64*1024), sendWin: 65535, streamID: 1}
	if _, err := c.Write([]byte(h2Preface)); err != nil {
		return nil, err
	}
	if err := h.writeFrame(h2Settings, 0, 0, settingsPayload()); err != nil {
		return nil, err
	}
	h.writeFrame(h2WindowUpdate, 0, 0, u32(15663105))
	hdr := encodeHeaders([][2]string{
		{":method", "GET"},
		{":scheme", "https"},
		{":authority", host},
		{":path", path},
		{"user-agent", flvUA},
		{"accept", "*/*"},
		{"accept-encoding", "gzip, deflate, br"},
		{"accept-language", "zh-CN,zh;q=0.9,en;q=0.8"},
		{"referer", "https://" + host + "/"},
		{"origin", "https://" + host},
		{"sec-fetch-dest", "video"},
		{"sec-fetch-mode", "no-cors"},
		{"sec-fetch-site", "cross-site"},
		{"priority", "u=3, i"},
	})
	if err := h.writeFrame(h2Headers, 0, 1, hdr); err != nil {
		return nil, err
	}
	return h, nil
}

func queryValue(q, key string) string {
	for _, kv := range strings.Split(q, "&") {
		i := strings.IndexByte(kv, '=')
		if i < 0 {
			continue
		}
		if kv[:i] == key {
			return kv[i+1:]
		}
	}
	return ""
}

func AcceptH2(c net.Conn, br *bufio.Reader, prefix string, token func(string) bool) (Conn, error) {
	pre := make([]byte, len(h2Preface))
	if _, err := io.ReadFull(br, pre); err != nil {
		return nil, err
	}
	if string(pre) != h2Preface {
		return nil, errH2
	}
	h := &h2Conn{c: c, br: br, sendWin: 65535}
	if err := h.writeFrame(h2Settings, 0, 0, settingsPayload()); err != nil {
		return nil, err
	}
	path := ""
	for i := 0; i < 8; i++ {
		typ, flags, sid, pl, err := h.readFrame()
		if err != nil {
			return nil, err
		}
		if typ == h2Settings && flags&h2FlagAck == 0 {
			if len(pl) > 0 {
				h.applySettings(pl)
			}
			h.writeFrame(h2Settings, h2FlagAck, 0, nil)
			continue
		}
		if typ == h2Headers {
			kv, err := decodeHeaders(pl)
			if err != nil {
				return nil, err
			}
			path = kv[":path"]
			h.streamID = sid
			break
		}
	}
	if h.streamID == 0 {
		return nil, errH2
	}
	p := path
	q := ""
	if i := strings.IndexByte(p, '?'); i >= 0 {
		q = p[i+1:]
		p = p[:i]
	}
	if !strings.HasPrefix(p, prefix) {
		return nil, errH2
	}
	if token != nil && !token(queryValue(q, "token")) {
		return nil, errH2
	}
	resp := encodeHeaders([][2]string{
		{":status", "200"},
		{"content-type", "video/x-flv"},
		{"cache-control", "no-cache"},
		{"access-control-allow-origin", "*"},
	})
	if err := h.writeFrame(h2Headers, 0, h.streamID, resp); err != nil {
		return nil, err
	}
	return h, nil
}
