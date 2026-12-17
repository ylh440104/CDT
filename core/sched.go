package cdt

import (
	"log"
	"os"
	"sync"
	"time"
)

const (
	laneWindow = 250 * time.Millisecond

	laneMaxWeight = 16

	laneRateAlpha = 0.6
)

type laneStat struct {
	mu      sync.Mutex
	bytes   int64
	stallNs int64
	since   time.Time
	window  int64
	blocked float64
	rate    float64
}

func (ls *laneStat) observe(n int, d time.Duration) {
	ls.observeAt(n, d, time.Now())
}

func (ls *laneStat) observeAt(n int, d time.Duration, now time.Time) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.bytes += int64(n)
	ls.stallNs += int64(d)
	if ls.since.IsZero() {
		ls.since = now
		return
	}
	elapsed := now.Sub(ls.since)
	if elapsed < laneWindow {
		return
	}
	inst := float64(ls.bytes) / elapsed.Seconds()
	if ls.rate == 0 {
		ls.rate = inst
	} else {
		ls.rate = laneRateAlpha*ls.rate + (1-laneRateAlpha)*inst
	}
	ls.window = int64(elapsed)
	ls.blocked = float64(ls.stallNs) / float64(elapsed)
	if ls.blocked > 1 {
		ls.blocked = 1
	}
	ls.bytes = 0
	ls.stallNs = 0
	ls.since = now
}

func (ls *laneStat) currentRate() float64 {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.rate
}

func (ls *laneStat) blockedFraction() float64 {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.blocked
}

func laneWeight(blocked float64) int32 {
	if blocked <= 0.02 {
		return laneMaxWeight
	}
	w := int32(float64(laneMaxWeight) * (1 - blocked))
	if w < 1 {
		w = 1
	}
	return w
}

func (s *Session) rebalance() {
	local := s.snapshot()
	if len(local) < 2 {
		return
	}

	for _, p := range local {
		if p.weight == nil || p.stat == nil {
			continue
		}
		p.weight.Store(laneWeight(p.stat.blockedFraction()))
	}

	if os.Getenv("CDT_LANES") != "" {
		for i, p := range local {
			log.Printf("cdt: lane %d rate=%.0f B/s weight=%d blocked=%.0f%%",
				i, p.stat.currentRate(), p.weight.Load(), p.stat.blockedFraction()*100)
		}
	}
}

func (s *Session) laneWeights() []int32 {
	local := s.snapshot()
	out := make([]int32, 0, len(local))
	for _, p := range local {
		if p.weight == nil {
			out = append(out, 0)
			continue
		}
		out = append(out, p.weight.Load())
	}
	return out
}
