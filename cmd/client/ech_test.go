package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"cdt/core"
	utls "github.com/refraction-networking/utls"
)

func echTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "inner.example"},
		DNSNames:     []string{"inner.example"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestChromePresetECHAccepted(t *testing.T) {
	key, err := cdt.GenerateECHKey("outer.example", 64)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 1)
	server := &tls.Config{
		Certificates:             []tls.Certificate{echTestCertificate(t)},
		MinVersion:               tls.VersionTLS13,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: key.Config, PrivateKey: key.PrivateKey}},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			seen <- h.ServerName
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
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
		c.(*tls.Conn).Handshake()
	}()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &utls.Config{
		ServerName:                     "inner.example",
		MinVersion:                     utls.VersionTLS13,
		NextProtos:                     []string{"h2", "http/1.1"},
		InsecureSkipVerify:             true,
		EncryptedClientHelloConfigList: key.List,
	}
	uc := utls.UClient(raw, cfg, utls.HelloCustom)
	for i := range spec.Extensions {
		if a, ok := spec.Extensions[i].(*utls.ALPNExtension); ok {
			a.AlpnProtocols = []string{"h2", "http/1.1"}
		}
	}
	if err := uc.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := uc.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if err := uc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if !uc.ConnectionState().ECHAccepted {
		t.Fatal("server did not confirm ECH")
	}
	select {
	case got := <-seen:
		if got != "inner.example" {
			t.Fatalf("server received inner SNI %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not report a ClientHello")
	}
}
