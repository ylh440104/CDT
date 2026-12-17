package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"cdt/core"
)

func TestOwnedServerListenerJoinsOrdinaryLiveRelay(t *testing.T) {
	const name = "owned-local-test.invalid"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: stamp.Add(-time.Hour), NotAfter: stamp.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(trust)
	set, err := cdt.NewSecretSet([]byte("owned-listener-cleanup-test-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	budget, err := cdt.NewOwnedRelayBudget(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	target := make(chan error, 1)
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			target <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var prefix [16]byte
		if _, err = io.ReadFull(conn, prefix[:]); err != nil {
			target <- err
			return
		}
		if _, err = conn.Write(prefix[:]); err != nil {
			target <- err
			return
		}
		// A graceful listener close ends this otherwise healthy live stream.
		if _, err = conn.Read(prefix[:1]); err == io.EOF {
			err = nil
		}
		target <- err
	}()
	done := make(chan error, 1)
	go func() {
		done <- serveBoundedOwnedTLS(l, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, set,
			&cdt.Shaper{Profile: "throughput"}, 2, 2, 1, 10*time.Second, budget)
	}()
	raw, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	client, err := cdt.NewSessionTLS(tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: name,
		NextProtos: cdt.TLSStreamALPNs()}), &cdt.Shaper{Profile: "throughput"}, set, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	stream, err := client.OpenStream([]byte(echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	payload := []byte("normal-local-io.")
	ok := make(chan bool, 1)
	go func() {
		if _, err := stream.Write(payload); err != nil {
			ok <- false
			return
		}
		back := make([]byte, len(payload))
		_, err := io.ReadFull(stream, back)
		ok <- err == nil && bytes.Equal(back, payload)
	}()
	select {
	case good := <-ok:
		if !good {
			t.Fatal("ordinary live stream did not echo")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ordinary live stream timed out")
	}
	l.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stopped listener neither returned error nor documented shutdown")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("owned listener did not join its handlers")
	}
	select {
	case err := <-target:
		if err != nil {
			t.Fatal("target did not close normally", err)
		}
	case <-time.After(time.Second):
		t.Fatal("target socket outlived listener")
	}
	select {
	case <-client.Closed():
	case <-time.After(time.Second):
		t.Fatal("client carrier remained active after shutdown")
	}
}
