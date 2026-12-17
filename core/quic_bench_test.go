package cdt

import (
	"context"
	"crypto/tls"
	"io"
	"os"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

func TestQUICRawThroughput(t *testing.T) {
	if os.Getenv("CDT_BENCH") == "" {
		t.Skip("set CDT_BENCH=1 to run")
	}
	crt := testCert(t)
	const alpn = "h3-bench"
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{crt},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
	}, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	const total = 8 << 20
	srvErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := l.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		s, err := c.AcceptStream(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		buf := make([]byte, 1417)
		for remaining := total; remaining > 0; {
			n, err := s.Write(buf[:min(remaining, len(buf))])
			if err != nil {
				srvErr <- err
				return
			}
			remaining -= n
		}
		srvErr <- s.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, l.Addr().String(), &tls.Config{
		ServerName:         "bench",
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{alpn},
		InsecureSkipVerify: true,
	}, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "done")
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A locally opened stream isn't visible to the peer until data or FIN.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.SetReadDeadline(time.Now().Add(15 * time.Second))
	start := time.Now()
	n, err := io.CopyN(io.Discard, s, total)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	d := time.Since(start)
	t.Logf("QUIC loopback: %d bytes in %v = %.2f MiB/s", n, d, float64(n)/(1<<20)/d.Seconds())
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}
