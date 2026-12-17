package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOwnedTLSIdentityChecks(t *testing.T) {
	crt := &x509.Certificate{
		Raw:         []byte("pinned DER bytes"),
		DNSNames:    []string{"owner.example"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(time.Hour),
	}
	sum := sha256.Sum256(crt.Raw)
	pin := hex.EncodeToString(sum[:])
	for _, tt := range []struct {
		name, pin, host string
		alter           func(*x509.Certificate)
		fail            bool
	}{
		{"good", strings.ToUpper(pin), "owner.example", nil, false},
		{"ip", pin, "127.0.0.1", nil, false},
		{"wrong-pin", strings.Repeat("a", 64), "owner.example", nil, true},
		{"wrong-host", pin, "other.example", nil, true},
		{"expired", pin, "owner.example", func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }, true},
		{"future", pin, "owner.example", func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cp := *crt
			if tt.alter != nil {
				tt.alter(&cp)
			}
			config, err := ownedTLSConfig(tt.host, tt.pin)
			if err != nil {
				t.Fatal(err)
			}
			err = config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&cp}})
			if (err != nil) != tt.fail {
				t.Fatalf("verification = %v, expected failure %v", err, tt.fail)
			}
		})
	}
	for _, invalid := range []string{"", "x", "abcd", strings.Repeat("g", 64)} {
		if _, err := ownedTLSConfig("owner.example", invalid); err == nil {
			t.Fatalf("accepted malformed pin %q", invalid)
		}
	}
}
