package cdt

import (
	"crypto/rand"
	"crypto/tls"
	"net"
	"testing"
)

func randomBuf(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestDecodeFrameGarbage(t *testing.T) {
	for i := 0; i < 2000; i++ {
		b := randomBuf(i % 64)
		decodeFrame(b)
	}
}

func TestUnwrapGarbage(t *testing.T) {
	sh := &Shaper{PadMin: 64, PadMax: 512}
	for i := 0; i < 2000; i++ {
		sh.Unwrap(randomBuf(i % 64))
	}
}

func TestParseClientHelloGarbage(t *testing.T) {
	for i := 0; i < 2000; i++ {
		ParseClientHello(randomBuf(i % 256))
	}
}

func TestParseClientHelloTruncated(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "trunc.example", InsecureSkipVerify: true})
		tc.Handshake()
	}()
	buf := make([]byte, 8192)
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	full := buf[:n]
	for i := 0; i <= len(full); i++ {
		_, _, need, perr := ParseClientHello(full[:i])
		if perr != nil {
			continue
		}
		if i < 5 && need != 5 {
			t.Fatalf("i=%d need=%d", i, need)
		}
		if i >= 5 && need != 0 && need <= i {
			t.Fatalf("i=%d need=%d not advancing", i, need)
		}
	}
}

func TestSIDRandomNeverValid(t *testing.T) {
	sec := []byte("k")
	for i := 0; i < 500; i++ {
		if CheckSID(sec, "a.example", randomBuf(sidLen)) {
			t.Fatal("random sid accepted")
		}
	}
}

func TestEnvelopeHidesSize(t *testing.T) {
	sh := &Shaper{PadMin: 64, PadMax: 512}
	f := encodeFrame(frame{typ: tData, sid: 1, pay: make([]byte, 64)})
	sizes := make(map[int]bool)
	for i := 0; i < 200; i++ {
		sizes[len(sh.Wrap(f))] = true
	}
	if len(sizes) < 2 {
		t.Fatal("padding must vary")
	}
}
