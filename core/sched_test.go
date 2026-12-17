package cdt

import (
	"sync/atomic"
	"testing"
	"time"
)

type fakeLane struct {
	delay time.Duration
	bytes atomic.Int64
}

func (f *fakeLane) Read(p []byte) (int, error) { return 0, nil }
func (f *fakeLane) Write(p []byte) (int, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.bytes.Add(int64(len(p)))
	return len(p), nil
}
func (f *fakeLane) Close() error                    { return nil }
func (f *fakeLane) SetReadDeadline(time.Time) error { return nil }
func (f *fakeLane) Ping() error                     { return nil }

func newTestSession(paths int) (*Session, []*fakeLane) {
	s := &Session{
		paths:  make([]*sessionPath, 0, paths),
		closed: make(chan struct{}),
		sendCh: make(chan outFrame, 4096),
	}
	lanes := make([]*fakeLane, 0, paths)
	for i := 0; i < paths; i++ {
		f := &fakeLane{}
		lanes = append(lanes, f)
		s.paths = append(s.paths, newPath(f, nil))
	}
	s.rebuildSnapLocked()
	return s, lanes
}

func TestPickPathEqualWeights(t *testing.T) {
	s, lanes := newTestSession(4)
	counts := make([]int, len(lanes))
	for i := 0; i < 4000; i++ {
		p := s.pickPath()
		for idx, lane := range lanes {
			if p.conn == lane {
				counts[idx]++
			}
		}
	}
	for i, c := range counts {
		if c < 950 || c > 1050 {
			t.Fatalf("lane %d got %d of 4000 frames, want about 1000 (%v)", i, c, counts)
		}
	}
}

func TestPickPathWeighted(t *testing.T) {
	s, lanes := newTestSession(2)
	s.paths[0].weight.Store(laneMaxWeight)
	s.paths[1].weight.Store(1)
	counts := make([]int, len(lanes))
	const total = 1700
	for i := 0; i < total; i++ {
		p := s.pickPath()
		for idx, lane := range lanes {
			if p.conn == lane {
				counts[idx]++
			}
		}
	}
	share := float64(counts[0]) / total
	want := 16.0 / 17.0
	if share < want-0.05 || share > want+0.05 {
		t.Fatalf("fast lane share = %.3f, want about %.3f (%v)", share, want, counts)
	}
}

func TestRebalanceFavoursUnblockedLane(t *testing.T) {
	s, _ := newTestSession(2)
	free, throttled := s.paths[0], s.paths[1]

	free.stat.blocked = 0
	throttled.stat.blocked = 0.9

	s.rebalance()

	wFree, wSlow := free.weight.Load(), throttled.weight.Load()
	if wFree <= wSlow {
		t.Fatalf("unblocked lane weight %d not above throttled lane weight %d", wFree, wSlow)
	}
	if wFree != laneMaxWeight {
		t.Fatalf("unblocked lane weight = %d, want %d", wFree, laneMaxWeight)
	}
	if wSlow >= laneMaxWeight/2 {
		t.Fatalf("throttled lane weight = %d, want well below %d", wSlow, laneMaxWeight/2)
	}
	t.Logf("weights unblocked=%d throttled=%d", wFree, wSlow)
}

func TestRebalanceKeepsEqualLanes(t *testing.T) {
	s, _ := newTestSession(4)
	for _, p := range s.paths {
		p.stat.blocked = 0

		p.stat.rate = 1
	}
	s.paths[0].stat.rate = 1e6
	s.paths[1].stat.rate = 1e3
	s.rebalance()
	for i, w := range s.laneWeights() {
		if w != laneMaxWeight {
			t.Fatalf("lane %d weight = %d, want %d for an unblocked lane", i, w, laneMaxWeight)
		}
	}
}

func TestObserveMeasuresRate(t *testing.T) {
	quick := &laneStat{}
	slow := &laneStat{}
	base := time.Now()

	for w := 1; w <= 8; w++ {
		now := base.Add(time.Duration(w) * laneWindow)
		for i := 0; i < 200; i++ {
			quick.observeAt(1400, time.Microsecond, now)
		}
		for i := 0; i < 20; i++ {
			slow.observeAt(1400, 5*time.Millisecond, now)
		}
	}
	qr, sr := quick.currentRate(), slow.currentRate()
	if qr <= sr {
		t.Fatalf("quick lane rate %.0f not above slow lane rate %.0f", qr, sr)
	}
	ratio := qr / sr
	if ratio < 8 {
		t.Fatalf("rate ratio only %.1f, want about 10 (quick %.0f, slow %.0f)", ratio, qr, sr)
	}
	if quick.blockedFraction() >= slow.blockedFraction() {
		t.Fatalf("quick blocked %.3f not below slow blocked %.3f",
			quick.blockedFraction(), slow.blockedFraction())
	}
	t.Logf("rate ratio %.1f:1 (quick %.0f B/s, slow %.0f B/s)", ratio, qr, sr)
}

func TestSinglePathUnchanged(t *testing.T) {
	s, lanes := newTestSession(1)
	for i := 0; i < 100; i++ {
		if p := s.pickPath(); p.conn != lanes[0] {
			t.Fatalf("single path session returned another carrier")
		}
	}
}
