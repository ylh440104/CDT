package cdt

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxFrame   = 1 << 20
	maxMessage = 4 << 20
)

const (
	opCont  = 0x0
	opText  = 0x1
	opBin   = 0x2
	opClose = 0x8
	opPing  = 0x9
	opPong  = 0xA
)

var errFrameTooBig = errors.New("cdt: frame too big")

type WSConn struct {
	c      net.Conn
	br     *bufio.Reader
	client bool
	wmu    sync.Mutex
	cmu    sync.Mutex
	closed bool
}

func acceptKeyOf(k string) string {
	h := sha1.New()
	io.WriteString(h, k+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func readHeader(br *bufio.Reader) (string, map[string]string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", nil, err
	}
	status := strings.TrimSpace(line)
	hdr := make(map[string]string, 16)
	for {
		line, err = br.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		hdr[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
	}
	return status, hdr, nil
}

func DialWS(c net.Conn, host, path, protocol string) (*WSConn, error) {
	var kb [16]byte
	if _, err := rand.Read(kb[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(kb[:])
	var sb strings.Builder
	sb.WriteString("GET " + path + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + host + "\r\n")
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Sec-WebSocket-Key: " + key + "\r\n")
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	if protocol != "" {
		sb.WriteString("Sec-WebSocket-Protocol: " + protocol + "\r\n")
	}
	sb.WriteString("Origin: https://" + host + "\r\n")
	sb.WriteString("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\r\n")
	sb.WriteString("Accept: */*\r\n")
	sb.WriteString("Accept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\n")
	sb.WriteString("\r\n")
	if _, err := c.Write([]byte(sb.String())); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(c, 64*1024)
	status, hdr, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(status, " 101") {
		return nil, errors.New("cdt: upgrade rejected: " + status)
	}
	if hdr["sec-websocket-accept"] != acceptKeyOf(key) {
		return nil, errors.New("cdt: bad accept key")
	}
	return &WSConn{c: c, br: br, client: true}, nil
}

func AcceptWS(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("cdt: not an upgrade request")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("cdt: no key")
	}
	proto := r.Header.Get("Sec-WebSocket-Protocol")
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("cdt: no hijacker")
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Sec-WebSocket-Accept: " + acceptKeyOf(key) + "\r\n")
	if proto != "" {
		sb.WriteString("Sec-WebSocket-Protocol: " + proto + "\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := c.Write([]byte(sb.String())); err != nil {
		c.Close()
		return nil, err
	}
	return &WSConn{c: c, br: brw.Reader, client: false}, nil
}

func (w *WSConn) ReadMessage() ([]byte, error) {
	var msg []byte
	for {
		fin, op, p, err := w.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case opPing:
			w.WriteControl(opPong, p)
			continue
		case opPong:
			continue
		case opClose:
			w.Close()
			return nil, io.EOF
		case opText, opBin, opCont:
			if len(msg)+len(p) > maxMessage {
				return nil, errFrameTooBig
			}
			msg = append(msg, p...)
			if fin {
				return msg, nil
			}
		default:
			return nil, errors.New("cdt: bad opcode")
		}
	}
}

func (w *WSConn) WriteMessage(p []byte) error {
	return w.writeFrame(opBin, p)
}

func (w *WSConn) WriteControl(op int, p []byte) error {
	return w.writeFrame(op, p)
}

func (w *WSConn) writeFrame(op int, p []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed {
		return io.ErrClosedPipe
	}
	b0 := byte(0x80) | byte(op)
	n := len(p)
	var h []byte
	switch {
	case n < 126:
		h = []byte{b0, byte(n)}
	case n <= 0xffff:
		h = []byte{b0, 126, byte(n >> 8), byte(n)}
	default:
		h = make([]byte, 10)
		h[0], h[1] = b0, 127
		binary.BigEndian.PutUint64(h[2:], uint64(n))
	}
	var mk [4]byte
	if w.client {
		h[1] |= 0x80
		rand.Read(mk[:])
		h = append(h, mk[:]...)
	}
	buf := make([]byte, 0, len(h)+n)
	buf = append(buf, h...)
	if w.client {
		body := make([]byte, n)
		for i := 0; i < n; i++ {
			body[i] = p[i] ^ mk[i%4]
		}
		buf = append(buf, body...)
	} else {
		buf = append(buf, p...)
	}
	_, err := w.c.Write(buf)
	return err
}

func (w *WSConn) readFrame() (bool, int, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		return false, 0, nil, err
	}
	fin := h[0]&0x80 != 0
	op := int(h[0] & 0x0f)
	masked := h[1]&0x80 != 0
	n := int64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(w.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		n = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(w.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		n = int64(binary.BigEndian.Uint64(b[:]))
	}
	if n < 0 || n > maxFrame {
		return false, 0, nil, errFrameTooBig
	}
	var mk [4]byte
	if masked {
		if _, err := io.ReadFull(w.br, mk[:]); err != nil {
			return false, 0, nil, err
		}
	}
	body := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(w.br, body); err != nil {
			return false, 0, nil, err
		}
	}
	if masked {
		for i := range body {
			body[i] ^= mk[i%4]
		}
	}
	return fin, op, body, nil
}

func (w *WSConn) Close() error {
	w.cmu.Lock()
	if w.closed {
		w.cmu.Unlock()
		return nil
	}
	w.closed = true
	w.cmu.Unlock()
	return w.c.Close()
}

func (w *WSConn) SetReadDeadline(t time.Time) error {
	return w.c.SetReadDeadline(t)
}

func (w *WSConn) SetWriteDeadline(t time.Time) error {
	return w.c.SetWriteDeadline(t)
}
