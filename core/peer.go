package cdt

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	PeerAddr   string
	PeerSecret []byte
	peerGuard  = newGuard(120 * time.Second)
)

const peerSkew = 60

func peerSig(secret []byte, key string, ts int64, nonce string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cdt-peer-v2"))
	m.Write([]byte(key))
	m.Write([]byte("|"))
	m.Write([]byte(strconv.FormatInt(ts, 10)))
	m.Write([]byte("|"))
	m.Write([]byte(nonce))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

func peerKey(secret []byte, nonce, label string) []byte {
	return hkdf([]byte(nonce), secret, []byte("cdt-peer-"+label), 32)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

type sealedStream struct {
	c  net.Conn
	tx interface {
		Seal(dst, nonce, plaintext, ad []byte) []byte
	}
	rx interface {
		Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	}
	sc   uint64
	rc   uint64
	mu   sync.Mutex
	rbuf []byte
}

func newSealed(c net.Conn, k1, k2 []byte, initiator bool) (*sealedStream, error) {
	txKey, rxKey := k1, k2
	if initiator {
		txKey, rxKey = k1, k2
	} else {
		txKey, rxKey = k2, k1
	}
	tx, err := chacha20poly1305.New(txKey)
	if err != nil {
		return nil, err
	}
	rx, err := chacha20poly1305.New(rxKey)
	if err != nil {
		return nil, err
	}
	return &sealedStream{c: c, tx: tx, rx: rx}, nil
}

func (s *sealedStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	ct := s.tx.Seal(nil, ctrNonce(s.sc), p, nil)
	s.sc++
	s.mu.Unlock()
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(ct)))
	buf := make([]byte, 0, 4+len(ct))
	buf = append(buf, h[:]...)
	buf = append(buf, ct...)
	if _, err := s.c.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *sealedStream) Read(p []byte) (int, error) {
	if len(s.rbuf) == 0 {
		var h [4]byte
		if _, err := io.ReadFull(s.c, h[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(h[:]))
		if n <= 0 || n > 1<<20 {
			return 0, io.ErrUnexpectedEOF
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(s.c, ct); err != nil {
			return 0, err
		}
		pt, err := s.rx.Open(nil, ctrNonce(s.rc), ct, nil)
		if err != nil {
			return 0, err
		}
		s.rc++
		s.rbuf = pt
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	return n, nil
}

func (s *sealedStream) Close() error {
	return s.c.Close()
}

func ServeRelay(ln net.Listener, secret []byte) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleRelayLink(c, secret)
	}
}

func handleRelayLink(c net.Conn, secret []byte) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) != 4 {
		return
	}
	key, tsStr, nonce, sig := f[0], f[1], f[2], f[3]
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return
	}
	if d := time.Now().Unix() - ts; d > peerSkew || d < -peerSkew {
		return
	}
	if !hmac.Equal([]byte(peerSig(secret, key, ts, nonce)), []byte(sig)) {
		return
	}
	if !peerGuard.firstUse(nonce) {
		return
	}
	ss, err := newSealed(&bufConn{Conn: c, r: br}, peerKey(secret, nonce, "c2s"), peerKey(secret, nonce, "s2c"), false)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	e := pairFor(key)
	select {
	case <-e.ready:
	case <-time.After(10 * time.Second):
		dropPair(key, e)
		return
	}
	e.mu.Lock()
	conn := e.conn
	e.mu.Unlock()
	if conn == nil {
		dropPair(key, e)
		return
	}
	io.Copy(conn, ss)
	e.close()
	dropPair(key, e)
}

func relayUpPeer(st *Stream, key string) {
	c, err := net.DialTimeout("tcp", PeerAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	ts := time.Now().Unix()
	nonce := randHex(9)
	if _, err := fmt.Fprintf(c, "%s %d %s %s\n", key, ts, nonce, peerSig(PeerSecret, key, ts, nonce)); err != nil {
		return
	}
	ss, err := newSealed(c, peerKey(PeerSecret, nonce, "c2s"), peerKey(PeerSecret, nonce, "s2c"), true)
	if err != nil {
		return
	}
	io.Copy(ss, st)
}
