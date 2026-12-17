package cdt

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestECHGenerateAndParse(t *testing.T) {
	key, err := GenerateECHKey("public.example.com", 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(key.PrivateKey) != 32 {
		t.Fatalf("private key size %d", len(key.PrivateKey))
	}
	name, id, pub, err := ParseECHConfig(key.Config)
	if err != nil {
		t.Fatal(err)
	}
	if name != "public.example.com" || id != 0x01 || len(pub) != 32 {
		t.Fatalf("parsed name=%q id=%d pub=%d", name, id, len(pub))
	}
}

func TestECHListRoundTrip(t *testing.T) {
	key, err := GenerateECHKey("outer.example.com", 32)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ECHConfigFromList(key.List)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg, key.Config) {
		t.Fatal("list/config mismatch")
	}
	if !bytes.Equal(ECHListFromConfig(cfg), key.List) {
		t.Fatal("re-wrap mismatch")
	}
}

func TestECHRejectsBadInput(t *testing.T) {
	if _, err := GenerateECHKey("", 64); err == nil {
		t.Fatal("accepted empty public name")
	}
	if _, err := ECHConfigFromList([]byte{0}); err == nil {
		t.Fatal("accepted short list")
	}
	if _, _, _, err := ParseECHConfig([]byte{0xfe, 0x0d, 0x00, 0x01, 0x01}); err == nil {
		t.Fatal("accepted truncated config")
	}
	bad := []byte{0xff, 0xff, 0x00, 0x01, 0x01}
	if _, _, _, err := ParseECHConfig(bad); err == nil {
		t.Fatal("accepted bad version")
	}
}

// TestECHHandshakeWithStdlib drives a real handshake between crypto/tls's own
// ECH client and server using the config bytes this package produces. A format
// error would surface here as a handshake failure.
func TestECHHandshakeWithStdlib(t *testing.T) {
	key, err := GenerateECHKey("outer.example.com", 64)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert(t)

	var gotInner string
	clientHello := make(chan string, 1)
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: key.Config, PrivateKey: key.PrivateKey},
		},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			gotInner = hello.ServerName
			select {
			case clientHello <- hello.ServerName:
			default:
			}
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = c.(*tls.Conn).Handshake()
	}()

	cliCfg := &tls.Config{
		ServerName:                     "real.example.com",
		InsecureSkipVerify:             true,
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: key.List,
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tc := tls.Client(raw, cliCfg)
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("ech handshake failed: %v", err)
	}
	select {
	case inner := <-clientHello:
		if inner != "real.example.com" {
			t.Fatalf("server saw %q, want the inner name", inner)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("server never received a ClientHello (last=%q)", gotInner)
	}
	if !tc.ConnectionState().ECHAccepted {
		t.Fatal("server did not accept ECH (client resumed cleartext SNI)")
	}
}
