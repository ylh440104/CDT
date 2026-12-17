package cdt

import (
	"log"
	"os"
	"sync/atomic"
	"time"
)

var pipeOn = os.Getenv("CDT_PIPE_STATS") != ""

var (
	pipeTransport int64
	pipeFrame     int64
	pipeStream    int64
)

func init() {
	if !pipeOn {
		return
	}
	go func() {
		tk := time.NewTicker(5 * time.Second)
		for range tk.C {
			t := atomic.SwapInt64(&pipeTransport, 0)
			f := atomic.SwapInt64(&pipeFrame, 0)
			s := atomic.SwapInt64(&pipeStream, 0)
			log.Printf("pipe transport=%d frame=%d stream=%d (per5s, bytes)", t, f, s)
		}
	}()
}

func pipeAdd(counter *int64, n int) {
	if pipeOn && n > 0 {
		atomic.AddInt64(counter, int64(n))
	}
}
