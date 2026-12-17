package cdt

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestTLSStreamAuthenticatedRoundTrip(t *testing.T) {
	crt := testCert(t)
	cert, err := x509.ParseCertificate(crt.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 0 {
		t.Fatal("fixture assumption changed")
	}
	// The CLI's real pin, expiry and hostname checks are covered separately.
	verify := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || !bytes.Equal(cs.PeerCertificates[0].Raw, cert.Raw) {
			return errors.New("test pin mismatch")
		}
		return nil
	}
	keys, _ := NewSecretSet([]byte("active-application-key-11111"), []byte("prior-application-key-22222"))
	old, _ := NewSecretSet([]byte("prior-application-key-22222"))
	wrong, _ := NewSecretSet([]byte("other-application-key-33333"))
	for _, tt := range []struct {
		name, alpn string
		key        *SecretSet
		verify     func(tls.ConnectionState) error
		ver        uint16
	}{
		{"rotated-client", ALPNTLSStream, old, verify, tls.VersionTLS13},
		{"wrong-secret", ALPNTLSStream, wrong, verify, tls.VersionTLS13},
		{"wrong-alpn", "http/1.1", old, verify, tls.VersionTLS13},
		{"wrong-pin", ALPNTLSStream, old, func(tls.ConnectionState) error { return errors.New("wrong pin") }, tls.VersionTLS13},
		{"no-alpn", "", old, verify, tls.VersionTLS13},
		{"wrong-version", ALPNTLSStream, old, verify, tls.VersionTLS12},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, w := net.Pipe()
			defer r.Close()
			defer w.Close()
			sh := &Shaper{Profile: "throughput"}
			type outcome struct {
				s   *Session
				err error
			}
			out := make(chan outcome, 1)
			go func() {
				s, err := NewSessionTLS(tls.Server(r, &tls.Config{
					MinVersion: tls.VersionTLS13, NextProtos: []string{ALPNTLSStream},
					Certificates: []tls.Certificate{crt},
				}), sh, keys, false, 800*time.Millisecond)
				out <- outcome{s, err}
			}()
			var alpn []string
			if tt.alpn != "" {
				alpn = []string{tt.alpn}
			}
			cs, ce := NewSessionTLS(tls.Client(w, &tls.Config{
				MinVersion: tt.ver, MaxVersion: tt.ver, NextProtos: alpn,
				InsecureSkipVerify: true, VerifyConnection: tt.verify,
			}), sh, tt.key, true, 800*time.Millisecond)
			remote := <-out
			if tt.name != "rotated-client" {
				if ce == nil || remote.err == nil {
					t.Fatalf("refused setup: client=%v server=%v", ce, remote.err)
				}
				return
			}
			if ce != nil || remote.err != nil {
				t.Fatalf("client=%v server=%v", ce, remote.err)
			}
			defer cs.Close()
			defer remote.s.Close()
			st, err := cs.OpenStream([]byte("test"))
			if err != nil {
				t.Fatal(err)
			}
			peer, err := remote.s.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Repeat([]byte{0x5a}, 200<<10)
			go func() { _, _ = st.Write(want) }()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
				t.Fatal("application data mismatch", err)
			}
		})
	}
}

func TestTLSStreamSetupDeadlineIncludesKeyProof(t *testing.T) {
	l, r := net.Pipe()
	defer l.Close()
	defer r.Close()
	tc := tls.Client(r, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{ALPNTLSStream}})
	crt := testCert(t)
	srv := tls.Server(l, &tls.Config{
		Certificates: []tls.Certificate{crt}, NextProtos: []string{ALPNTLSStream},
		MinVersion: tls.VersionTLS13,
	})
	sec, _ := NewSecretSet([]byte("active-application-key-11111"))
	result := make(chan error, 1)
	go func() {
		_, err := NewSessionTLS(srv, nil, sec, false, 120*time.Millisecond)
		result <- err
	}()
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		var nerr net.Error
		if !errors.As(err, &nerr) || !nerr.Timeout() {
			t.Fatalf("expected timeout, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("key proof can block setup indefinitely")
	}
}
