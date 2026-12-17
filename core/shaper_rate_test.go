package cdt

import (
	"testing"
	"time"
)

func TestShaperRateFlatWhenNotModulated(t *testing.T) {
	sh := &Shaper{Rate: 1000000}
	base := time.Now()
	for i := 0; i < 20; i++ {
		if got := sh.curRate(base.Add(time.Duration(i) * 5 * time.Second)); got != 1000000 {
			t.Fatalf("unmodulated rate changed to %v", got)
		}
	}
}

func TestShaperRateModulatesWithinBounds(t *testing.T) {
	sh := &Shaper{Rate: 1000000, Modulate: true}
	base := time.Now()
	seen := make(map[float64]bool)
	for i := 0; i < 60; i++ {
		r := sh.curRate(base.Add(time.Duration(i) * 3 * time.Second))
		if r < 500000 || r > 1000000 {
			t.Fatalf("rate %v outside [0.5,1.0] of base", r)
		}
		seen[r] = true
	}
	if len(seen) < 3 {
		t.Fatalf("rate barely changed: %d distinct values", len(seen))
	}
}

func TestShaperRateHoldWithinInterval(t *testing.T) {
	sh := &Shaper{Rate: 1000000, Modulate: true}
	base := time.Now()
	first := sh.curRate(base)
	hold := sh.nextAdj.Sub(base)
	if hold < 2*time.Second {
		t.Fatalf("modulation interval too short: %v", hold)
	}
	for _, d := range []time.Duration{0, hold / 4, hold / 2, hold - time.Millisecond} {
		if got := sh.curRate(base.Add(d)); got != first {
			t.Fatalf("rate changed inside interval at %v: %v != %v", d, got, first)
		}
	}
	if got := sh.curRate(sh.nextAdj.Add(time.Millisecond)); got == first && hold < 18*time.Second {
		t.Fatal("rate did not change after interval")
	}
}

func TestShaperZeroRateStaysZero(t *testing.T) {
	sh := &Shaper{Rate: 0, Modulate: true}
	if got := sh.curRate(time.Now()); got != 0 {
		t.Fatalf("zero rate became %v", got)
	}
}
