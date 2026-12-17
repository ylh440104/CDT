package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"cdt/core"
)

func TestOwnedTLSBoundedSetupAndRecovery(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"loopback.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	keys, err := cdt.NewSecretSet([]byte("short-lived-test-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	finished := make(chan error, 1)
	go func() {
		finished <- serveOwnedTLS(l, cert, keys, &cdt.Shaper{Profile: "throughput"}, 4, 2, 1, 600*time.Millisecond)
	}()
	dial := func() *tls.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return tls.Client(c, &tls.Config{
			MinVersion: tls.VersionTLS13, NextProtos: cdt.TLSStreamALPNs(),
			InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, der) {
					return errors.New("test pin mismatch")
				}
				return nil
			}})
	}
	first := dial()
	if err := first.Handshake(); err != nil {
		t.Fatal(err)
	}
	// First client has not started its CDT session. A full pending queue
	// rejects the next setup without waiting on the older client's timeout.
	next := dial()
	if err := next.Handshake(); err == nil {
		t.Fatal("accepted above pending limit")
	}
	if _, err := first.Read(make([]byte, 1)); err == nil {
		t.Fatal("incomplete setup never retired")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("setup timeout not enforced by server")
	}
	setup := func() *cdt.Session {
		t.Helper()
		end := time.Now().Add(time.Second)
		for {
			s, err := cdt.NewSessionTLS(dial(), &cdt.Shaper{Profile: "throughput"}, keys, true, time.Second)
			if err == nil {
				t.Cleanup(s.Close)
				return s
			}
			if time.Now().After(end) {
				t.Fatalf("setup did not recover: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	a := setup()
	b := setup()
	if err := dial().Handshake(); err == nil {
		t.Fatal("accepted above active limit")
	}
	a.Close()
	c := setup()
	b.Close()
	c.Close()
	l.Close()
	select {
	case err := <-finished:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("listener stopped: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not stop")
	}
}
