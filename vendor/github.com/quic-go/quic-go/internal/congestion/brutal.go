package congestion

import (
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/logging"
)

// brutalSender is a fixed-rate congestion controller: it does not back off when
// packets are lost. On a lossy but high-capacity link, ordinary loss-based
// controllers collapse to a fraction of the available bandwidth because they
// treat every loss as congestion. Brutal keeps sending at the configured rate
// and relies on QUIC retransmission to fill the gaps.
//
// This is the same idea Hysteria's Brutal uses. The rate comes from the
// CDT_BRUTAL_RATE environment variable in bits per second; when unset the
// sender falls back to a conservative 100 Mbps.
type brutalSender struct {
	rttStats *utils.RTTStats

	maxDatagramSize protocol.ByteCount
	rate            protocol.ByteCount // bytes per second
	gain            float64

	pacer *pacer
}

func brutalRate() protocol.ByteCount {
	if v := os.Getenv("CDT_BRUTAL_RATE"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 8 && n <= 100_000_000_000 {
			return protocol.ByteCount(n / 8)
		}
	}
	return 100 * 1000 * 1000 / 8
}

func newBrutalSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) *brutalSender {
	b := &brutalSender{
		rttStats:        rttStats,
		maxDatagramSize: initialMaxDatagramSize,
		rate:            brutalRate(),
		gain:            1.5,
	}
	// Unlike the adaptive estimator, a configured rate is an exact
	// ceiling: do not add the standard pacer's 25% estimator headroom.
	b.pacer = &pacer{
		maxDatagramSize:   initialMaxDatagramSize,
		adjustedBandwidth: func() uint64 { return uint64(b.rate) },
	}
	b.pacer.budgetAtLastSent = b.pacer.maxBurstSize()
	return b
}

// window is the amount of data allowed in flight. It is rate times the round
// trip time, with a floor on the RTT so that a momentarily small sample does
// not shrink the window to nothing.
func (b *brutalSender) window() protocol.ByteCount {
	rtt := b.rttStats.SmoothedRTT()
	if rtt < 200*time.Millisecond {
		rtt = 200 * time.Millisecond
	}
	w := protocol.ByteCount(float64(b.rate) * rtt.Seconds() * b.gain)
	if w < 4*b.maxDatagramSize {
		w = 4 * b.maxDatagramSize
	}
	return w
}

func (b *brutalSender) TimeUntilSend(_ protocol.ByteCount) time.Time {
	return b.pacer.TimeUntilSend()
}

// Probing for sendability does not spend anything. Charging only real
// packets avoids depleting credit on repeated SendMode checks.
func (b *brutalSender) HasPacingBudget(now time.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *brutalSender) OnPacketSent(sentTime time.Time, _ protocol.ByteCount, _ protocol.PacketNumber, bytes protocol.ByteCount, _ bool) {
	b.pacer.SentPacket(sentTime, bytes)
}

func (b *brutalSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.window()
}

func (b *brutalSender) MaybeExitSlowStart() {}

func (b *brutalSender) OnPacketAcked(_ protocol.PacketNumber, _ protocol.ByteCount, _ protocol.ByteCount, _ time.Time) {
}

// OnCongestionEvent deliberately ignores loss: that is the entire point.
func (b *brutalSender) OnCongestionEvent(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount) {
}

func (b *brutalSender) OnRetransmissionTimeout(bool) {}

func (b *brutalSender) SetMaxDatagramSize(s protocol.ByteCount) {
	b.maxDatagramSize = s
	b.pacer.SetMaxDatagramSize(s)
}

func (b *brutalSender) InSlowStart() bool { return false }
func (b *brutalSender) InRecovery() bool  { return false }

func (b *brutalSender) GetCongestionWindow() protocol.ByteCount { return b.window() }

// Fixed-rate remains the CDT default so existing deployments don't silently
// change controller. CDT_BRUTAL=0 opts into standard adaptive CUBIC.
func NewSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount, tracer *logging.ConnectionTracer) SendAlgorithmWithDebugInfos {
	if os.Getenv("CDT_BRUTAL") != "0" {
		return newBrutalSender(rttStats, initialMaxDatagramSize)
	}
	return NewCubicSender(DefaultClock{}, rttStats, initialMaxDatagramSize, false, tracer)
}
