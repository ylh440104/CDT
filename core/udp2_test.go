package cdt

import (
	"io"
	"os"
	"testing"
	"time"
)

func TestUDP2Throughput(t *testing.T) {
	if os.Getenv("CDT_UDP2") == "" {
		t.Skip("set CDT_UDP2=1 to run")
	}
	l, err := ListenUDP2("127.0.0.1:0", 200, []byte("u2-test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	const total = 2 << 20
	srvErr := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		buf := make([]byte, 1417)
		for sent := 0; sent < total; sent += len(buf) {
			n := total - sent
			if n > len(buf) {
				n = len(buf)
			}
			if _, err := c.Write(buf[:n]); err != nil {
				srvErr <- err
				return
			}
		}
		srvErr <- nil
	}()

	c, err := DialUDP2(l.Addr().String(), "u2-test-secret", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	type res struct {
		n   int64
		err error
	}
	done := make(chan res, 1)
	go func() {
		n, err := io.CopyN(io.Discard, c, total)
		done <- res{n, err}
	}()
	var out res
	select {
	case out = <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("timeout: %s", c.(*u2conn).Stats())
	}
	if out.err != nil {
		t.Fatalf("copy: %v after %d bytes (%s)", out.err, out.n, c.(*u2conn).Stats())
	}
	n := out.n
	d := time.Since(start)
	t.Logf("UDP2 loopback: %d bytes in %v = %.2f MB/s", n, d, float64(n)/(1<<20)/d.Seconds())
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	c.Close()
}
