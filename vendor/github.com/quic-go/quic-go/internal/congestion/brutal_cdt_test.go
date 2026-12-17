package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

func TestCDTQuietFixedRatePacer(t *testing.T) {
	t.Setenv("CDT_BRUTAL_RATE", "1000000")
	now := time.Unix(1, 0)
	const mtu = protocol.ByteCount(1200)
	b := newBrutalSender(&utils.RTTStats{}, mtu)
	for i := 0; i < 100; i++ {
		if !b.HasPacingBudget(now) {
			t.Fatal("polling spent pacing credit")
		}
	}
	packets := 0
	for b.HasPacingBudget(now) {
		packets++
		if packets > 20 {
			t.Fatal("unbounded burst")
		}
		b.OnPacketSent(now, 0, 0, mtu, true)
	}
	wake := b.TimeUntilSend(0)
	if !wake.After(now) || wake.Sub(now) > 12*time.Millisecond {
		t.Fatalf("exhausted budget should schedule a future wake; got %v", wake)
	}
	if !b.HasPacingBudget(wake) {
		t.Fatal("scheduled wake did not restore send credit")
	}
}

func TestCDTControllerSelection(t *testing.T) {
	for _, mode := range []string{"", "0", "1"} {
		t.Setenv("CDT_BRUTAL", mode)
		got := NewSender(&utils.RTTStats{}, 1200, nil)
		switch s := got.(type) {
		case *cubicSender:
			if mode != "0" || s.reno {
				t.Fatalf("wrong adaptive mode for %q", mode)
			}
		case *brutalSender:
			if mode == "0" {
				t.Fatalf("fixed rate chosen for %q", mode)
			}
		default:
			t.Fatalf("unexpected controller %T", got)
		}
	}
}
