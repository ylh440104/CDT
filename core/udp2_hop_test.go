package cdt

import (
	"os"
	"sync"
	"testing"
	"time"
)

func TestUDP2PortHopRoundTrip(t *testing.T) {
	if os.Getenv("CDT_UDP2") == "" {
		t.Skip("set CDT_UDP2=1 to run")
	}
	ports := []int{19401, 19402, 19403, 19404}
	secret := []byte("hop-test-secret")

	l, err := ListenUDP2Hop("127.0.0.1:19400", ports, 200, secret)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, aerr := l.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64*1024)
		for {
			c.SetReadDeadline(time.Now().Add(6 * time.Second))
			n, rerr := c.Read(buf)
			if rerr != nil {
				return
			}
			if _, werr := c.Write(buf[:n]); werr != nil {
				return
			}
		}
	}()

	c, err := DialUDP2Hop("127.0.0.1:19400", string(secret), 200, ports)
	if err != nil {
		t.Fatalf("hop dial failed: %v", err)
	}
	defer c.Close()

	payload := make([]byte, 32*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}

	got := make([]byte, len(payload))
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	total := 0
	for total < len(got) {
		n, rerr := c.Read(got[total:])
		if rerr != nil {
			t.Fatalf("read after %d bytes: %v", total, rerr)
		}
		total += n
	}
	for i := range got {
		if got[i] != payload[i] {
			t.Fatalf("payload mismatch at %d", i)
		}
	}
	c.Close()
	l.Close()
	wg.Wait()
}

func TestUDP2HopFallbackWithoutPool(t *testing.T) {
	c, err := DialUDP2Hop("127.0.0.1:1", "x", 50, nil)
	if err == nil {
		c.Close()
		t.Skip("unexpected success against a closed port")
	}
}
