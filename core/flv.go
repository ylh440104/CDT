package cdt

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const flvUA = "Lavf/58.29.100"

type flvConn struct {
	c      net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	wmu    sync.Mutex
	remain int
	closed bool
}

func newFLVConn(c net.Conn, br *bufio.Reader) *flvConn {
	return &flvConn{c: c, br: br, bw: bufio.NewWriterSize(c, 64*1024)}
}

func DialFLV(c net.Conn, host, path string) (Conn, error) {
	var sb strings.Builder
	sb.WriteString("GET " + path + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + host + "\r\n")
	sb.WriteString("User-Agent: " + flvUA + "\r\n")
	sb.WriteString("Accept: */*\r\n")
	sb.WriteString("Accept-Encoding: identity\r\n")
	sb.WriteString("Referer: http://" + host + "/\r\n")
	sb.WriteString("Connection: keep-alive\r\n")
	sb.WriteString("\r\n")
	if _, err := c.Write([]byte(sb.String())); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(c, 64*1024)
	status, _, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(status, "200") {
		return nil, errors.New("cdt: flv rejected: " + status)
	}
	return newFLVConn(c, br), nil
}

func AcceptFLV(c net.Conn, br *bufio.Reader, path string) (Conn, error) {
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 200 OK\r\n")
	sb.WriteString("Content-Type: video/x-flv\r\n")
	sb.WriteString("Transfer-Encoding: chunked\r\n")
	sb.WriteString("Cache-Control: no-cache\r\n")
	sb.WriteString("Connection: keep-alive\r\n")
	sb.WriteString("\r\n")
	if _, err := c.Write([]byte(sb.String())); err != nil {
		return nil, err
	}
	return newFLVConn(c, br), nil
}

func (f *flvConn) Read(p []byte) (int, error) {
	for f.remain == 0 {
		line, err := f.br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		n, err := strconv.ParseInt(line, 16, 64)
		if err != nil {
			return 0, err
		}
		if n <= 0 {
			return 0, io.EOF
		}
		if n > maxEnvelope {
			return 0, errBadEnvelope
		}
		f.remain = int(n)
	}
	if len(p) > f.remain {
		p = p[:f.remain]
	}
	n, err := f.br.Read(p)
	f.remain -= n
	if f.remain == 0 {
		f.br.ReadByte()
		f.br.ReadByte()
	}
	return n, err
}

func (f *flvConn) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.closed {
		return 0, io.ErrClosedPipe
	}
	var h [20]byte
	b := strconv.AppendInt(h[:0], int64(len(p)), 16)
	if _, err := f.bw.Write(b); err != nil {
		return 0, err
	}
	f.bw.WriteString("\r\n")
	if _, err := f.bw.Write(p); err != nil {
		return 0, err
	}
	f.bw.WriteString("\r\n")
	if err := f.bw.Flush(); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *flvConn) Ping() error {
	var z [8]byte
	_, err := f.Write(z[:])
	return err
}

func (f *flvConn) SetReadDeadline(t time.Time) error {
	return f.c.SetReadDeadline(t)
}

func (f *flvConn) Close() error {
	f.wmu.Lock()
	if f.closed {
		f.wmu.Unlock()
		return nil
	}
	f.closed = true
	f.bw.WriteString("0\r\n\r\n")
	f.bw.Flush()
	f.wmu.Unlock()
	return f.c.Close()
}
