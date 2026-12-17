package cdt

import (
	"sync"
	"sync/atomic"
	"time"
)

// tlsReadIdle checks progress only at the interval boundary; there is no
// per-record timer arm/disarm. The public Conn deadlines of other transports
// are unchanged. An incomplete record does not keep a session alive.
type tlsReadIdle struct {
	start  time.Time
	seen   atomic.Int64
	mu     sync.Mutex
	timer  *time.Timer
	closed bool
}

func newTLSReadIdle(interval time.Duration, idle func()) *tlsReadIdle {
	w := &tlsReadIdle{start: time.Now()}
	w.mu.Lock()
	w.timer = time.AfterFunc(interval, func() {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return
		}
		left := interval - (time.Since(w.start) - time.Duration(w.seen.Load()))
		if left > 0 {
			w.timer.Reset(left)
			w.mu.Unlock()
			return
		}
		w.closed = true
		w.mu.Unlock()
		idle()
	})
	w.mu.Unlock()
	return w
}

func (w *tlsReadIdle) progress() {
	w.seen.Store(int64(time.Since(w.start)))
}

func (w *tlsReadIdle) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		w.closed = true
		w.timer.Stop()
	}
}
