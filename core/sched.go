package cdt

import (
	"log"
	"os"
	"sync"
	"time"
)

// Multi-path scheduling.
//
// Round-robin over the paths assumes every carrier is equally fast, which on a
// real link is rarely true: one TCP connection may be shaped while another is
// not, and a stalled path would otherwise keep pulling its full share of frames
// into the same queue that is already backed up. The scheduler here measures
// how much each path is actually draining and hands the fast ones a larger
// share, so the session rate follows the sum of what the carriers can take
// instead of the slowest one.
const (
	// laneWindow is the measurement interval for per-path rate. Shorter would
	// chase noise, longer would react too slowly to a path going bad.
	laneWindow = 250 * time.Millisecond
	// laneMaxWeight is the share of the fastest path. Every path keeps at least
	// weight 1 so a fresh path can still prove itself.
	laneMaxWeight = 16
	// laneRateAlpha smooths the per-window rate estimate.
	laneRateAlpha = 0.6
)

// laneStat tracks one path's measured drain rate. The fields are guarded by mu
// rather than reusing Session.pathMu, because observe runs on the write path
// where pickPath also takes pathMu.
type laneStat struct {
	mu      sync.Mutex
	bytes   int64
	stallNs int64
	since   time.Time
	window  int64   // length of the last closed measurement window, ns
	blocked float64 // share of that window spent blocked in Write
	rate    float64 // bytes per second, EWMA over laneWindow
}

// observe records one completed write. n is the frame size and d is how long
// the carrier took to accept it; a carrier that blocks is the one that is
// saturated, and its measured rate stays low because fewer bytes get through.
func (ls *laneStat) observe(n int, d time.Duration) {
	ls.observeAt(n, d, time.Now())
}

// observeAt is observe with an explicit timestamp, which keeps the window
// arithmetic testable without sleeping.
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

// blockedFraction reports how much of the last closed window was spent blocked
// in Write. It is the clearest signal that a carrier, not the session, is the
// limit.
func (ls *laneStat) blockedFraction() float64 {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.blocked
}

// laneWeight maps how much of the last window a carrier spent blocked in Write
// to its share of the next frames.
//
// Blocking, not measured throughput, is the signal here. Throughput is only a
// property of a carrier when the carriers are independent; several streams on
// one QUIC connection share that connection's capacity, so a lane we happen to
// feed less would also measure slower and the scheduler would starve it for no
// reason. A carrier that has room accepts writes without delay, while a shaped
// one blocks, and that difference is real on both kinds of setup.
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

// rebalance recomputes the weight of every path from how long its writes block.
// It is cheap enough to run a few times per second.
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

// laneWeights returns the current share of each path, for tests and logging.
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
