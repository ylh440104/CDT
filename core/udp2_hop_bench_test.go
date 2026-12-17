package cdt

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// runU2Transfer sends size bytes through the tunnel and returns the elapsed
// time, so hopping and fixed-port runs can be compared under identical code.
func runU2Transfer(t *testing.T, hop bool, size int) time.Duration {
	t.Helper()
	secret := []byte("bench-secret-0123456789")

	var l *u2Listener
	var err error
	var ports []int
	if hop {
		ports = []int{19501, 19502, 19503, 19504}
		l, err = ListenUDP2Hop("127.0.0.1:19500", ports, 500, secret)
	} else {
		l, err = ListenUDP2("127.0.0.1:19500", 500, secret)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i * 7)
	}

	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, aerr := l.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		c.Write(payload)
		// Hold the connection open until the reader signals it has everything;
		// closing early would truncate the transfer and look like a stall.
		<-done
	}()

	var c Conn
	if hop {
		c, err = DialUDP2Hop("127.0.0.1:19500", string(secret), 500, ports)
	} else {
		c, err = DialUDP2("127.0.0.1:19500", string(secret), 500, 0)
	}
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	start := time.Now()
	got := make([]byte, size)
	total := 0
	for total < size {
		c.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, rerr := c.Read(got[total:])
		if rerr != nil {
			t.Fatalf("read after %d of %d: %v", total, size, rerr)
		}
		total += n
	}
	elapsed := time.Since(start)
	close(done)
	c.Close()
	l.Close()
	wg.Wait()
	return elapsed
}

func TestUDP2HopVsFixedThroughput(t *testing.T) {
	if os.Getenv("CDT_UDP2") == "" {
		t.Skip("set CDT_UDP2=1 to run")
	}
	const size = 4 << 20 // 4 MB

	fixed := runU2Transfer(t, false, size)
	hop := runU2Transfer(t, true, size)

	mbps := func(d time.Duration) float64 {
		return float64(size) / d.Seconds() / (1 << 20)
	}
	t.Logf("fixed port: %v (%.2f MB/s)", fixed, mbps(fixed))
	t.Logf("port hopping: %v (%.2f MB/s)", hop, mbps(hop))
	if hop > 0 {
		t.Logf("hop costs %.0f%% throughput", (mbps(fixed)/mbps(hop)-1)*100)
	}
	if fixed < 500*time.Millisecond && hop > 3*fixed {
		t.Log(fmt.Sprintf("hopping is more than 3x slower than fixed (%v vs %v)", hop, fixed))
	}
}
