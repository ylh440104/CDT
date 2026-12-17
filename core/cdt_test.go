package cdt

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	pay := []byte("hello-cdt")
	f := frame{typ: tData, sid: 42, pay: pay}
	got, err := decodeFrame(encodeFrame(f))
	if err != nil {
		t.Fatal(err)
	}
	if got.typ != f.typ || got.sid != f.sid || !bytes.Equal(got.pay, pay) {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
}

func TestFrameRejectsShort(t *testing.T) {
	if _, err := decodeFrame([]byte{1, 2}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := decodeFrame([]byte{1, 0, 1, 0, 0, 0, 9, 1}); err == nil {
		t.Fatal("expected length error")
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	for _, p := range []string{"", "video", "chat", "api", "bulk"} {
		sh := &Shaper{Profile: p}
		f := encodeFrame(frame{typ: tData, sid: 7, pay: make([]byte, 200)})
		w := sh.Wrap(f)
		got, err := sh.Unwrap(w)
		if err != nil {
			t.Fatalf("profile %s: %v", p, err)
		}
		if !bytes.Equal(got, f) {
			t.Fatalf("profile %s: mismatch", p)
		}
		if len(w) < len(f) {
			t.Fatalf("profile %s: shrinking not allowed", p)
		}
	}
}

func TestEnvelopeRejectsBad(t *testing.T) {
	sh := &Shaper{}
	if _, err := sh.Unwrap(make([]byte, 4)); err == nil {
		t.Fatal("expected short error")
	}
	bad := make([]byte, 16)
	bad[3] = 200
	if _, err := sh.Unwrap(bad); err == nil {
		t.Fatal("expected bound error")
	}
}

func TestProfileSizes(t *testing.T) {
	for name, list := range profiles {
		for _, c := range list {
			if c.size < 40 || c.size > 1500 {
				t.Fatalf("%s: bad size %d", name, c.size)
			}
			if c.weight <= 0 {
				t.Fatalf("%s: bad weight %d", name, c.weight)
			}
		}
	}
}

func TestSID(t *testing.T) {
	sec := []byte("secret")
	sid := MakeSID(sec, "a.example")
	if len(sid) != sidLen {
		t.Fatalf("len %d", len(sid))
	}
	if !CheckSID(sec, "a.example", sid) {
		t.Fatal("valid rejected")
	}
	if CheckSID(sec, "b.example", sid) {
		t.Fatal("wrong sni accepted")
	}
	if CheckSID([]byte("other"), "a.example", sid) {
		t.Fatal("wrong key accepted")
	}
	if CheckSID(sec, "a.example", sid[:16]) {
		t.Fatal("short sid accepted")
	}
}

func TestParseClientHello(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
		tc.Handshake()
	}()
	buf := make([]byte, 4096)
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	sni, sid, need, err := ParseClientHello(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if need != 0 {
		t.Fatalf("need %d", need)
	}
	if sni != "example.com" {
		t.Fatalf("sni %q", sni)
	}
	if len(sid) != 32 {
		t.Fatalf("sid len %d", len(sid))
	}
}

func TestParseClientHelloRejectsPlain(t *testing.T) {
	if _, _, _, err := ParseClientHello([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err == nil {
		t.Fatal("expected not-tls error")
	}
	if _, _, need, err := ParseClientHello([]byte{22, 3, 1}); err != nil || need != 5 {
		t.Fatalf("need=%d err=%v", need, err)
	}
}

func TestToken(t *testing.T) {
	sec := []byte("k")
	tok := MakeToken(sec)
	if !CheckToken(sec, tok) {
		t.Fatal("valid token rejected")
	}
	if CheckToken([]byte("x"), tok) {
		t.Fatal("wrong key accepted")
	}
	if CheckToken(sec, "1.2.3") {
		t.Fatal("malformed accepted")
	}
}
