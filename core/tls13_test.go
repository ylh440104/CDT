package cdt

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cdt-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func parseServerHello(t *testing.T, b []byte) (uint16, []byte, [][2]int) {
	t.Helper()
	if len(b) < 4 || b[0] != tlsHsServerHello {
		t.Fatalf("not a ServerHello")
	}
	if len(b) < 39 {
		t.Fatalf("short ServerHello: %d", len(b))
	}
	if b[4] != 3 || b[5] != 3 {
		t.Fatalf("legacy version must be 0303, got %x", b[4:6])
	}
	sidLen := int(b[38])
	p := 39 + sidLen
	if p+5 > len(b) {
		t.Fatalf("short cipher section")
	}
	sid := b[39:p]
	cipher := uint16(b[p])<<8 | uint16(b[p+1])
	if b[p+2] != 0 {
		t.Fatalf("compression must be 0, got %d", b[p+2])
	}
	extLen := int(b[p+3])<<8 | int(b[p+4])
	if p+5+extLen > len(b) {
		t.Fatalf("bad extensions length")
	}
	q := b[p+5 : p+5+extLen]
	var out [][2]int
	for len(q) >= 4 {
		typ := int(q[0])<<8 | int(q[1])
		ln := int(q[2])<<8 | int(q[3])
		if 4+ln > len(q) {
			t.Fatalf("bad extension length")
		}
		out = append(out, [2]int{typ, ln})
		q = q[4+ln:]
	}
	return cipher, sid, out
}

func TestBuildServerHelloShape(t *testing.T) {
	sid := bytes.Repeat([]byte{0x5a}, 32)
	b := buildServerHello(sid, bytes.Repeat([]byte{0x11}, 32), []uint16{tls13AES256, tls13AES128})
	cipher, gotSID, exts := parseServerHello(t, b)
	if cipher != tls13AES128 {
		t.Fatalf("expected aes128 suite, got 0x%04x", cipher)
	}
	if !bytes.Equal(gotSID, sid) {
		t.Fatal("session id must be echoed verbatim")
	}
	if len(exts) != 2 {
		t.Fatalf("want 2 extensions, got %d", len(exts))
	}
	if exts[0] != [2]int{43, 2} {
		t.Fatalf("first extension must be supported_versions(43, len 2), got %v", exts[0])
	}
	if exts[1] != [2]int{51, 36} {
		t.Fatalf("second extension must be key_share(51, len 36), got %v", exts[1])
	}
}

func TestBuildServerHelloEmptySession(t *testing.T) {
	b := buildServerHello(nil, bytes.Repeat([]byte{1}, 32), []uint16{tls13AES128})
	cipher, sid, exts := parseServerHello(t, b)
	if cipher != tls13AES128 {
		t.Fatalf("cipher 0x%04x", cipher)
	}
	if len(sid) != 0 {
		t.Fatalf("empty session id must be echoed as empty, got %d bytes", len(sid))
	}
	if len(exts) != 2 || exts[0] != [2]int{43, 2} || exts[1] != [2]int{51, 36} {
		t.Fatalf("extensions wrong: %v", exts)
	}
}

func TestHandshakeWithGoClient(t *testing.T) {
	cert := testCert(t)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	errCh := make(chan error, 1)
	go func() {
		head, err := ReadHello(c1)
		if err != nil {
			errCh <- err
			return
		}
		srv, err := HandshakeTLS13(c1, head, cert, []string{"h2", "http/1.1"})
		if err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil {
			errCh <- err
			return
		}
		if string(buf) != "ping" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := srv.Write([]byte("pong")); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	cli := tls.Client(c2, &tls.Config{ServerName: "cdt-test", InsecureSkipVerify: true, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13})
	cli.SetDeadline(time.Now().Add(15 * time.Second))
	if err := cli.Handshake(); err != nil {
		t.Fatalf("go client handshake failed: %v", err)
	}
	if cli.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("ALPN = %q", cli.ConnectionState().NegotiatedProtocol)
	}
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatalf("read pong: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("got %q", buf)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
