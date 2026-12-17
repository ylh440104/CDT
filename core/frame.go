package cdt

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"time"
)

const (
	tOpen  = 1
	tData  = 2
	tClose = 3 // optional seq: exclusive DATA bound, zero for legacy close
	tWin   = 4
	tPing  = 5
	// tAttach asks the peer to bind this connection to an existing session so
	// the two share one stream table and frames can rotate over both.
	tAttach = 6
	// tHello announces the client's session token; the server adopts it so an
	// attaching connection can be matched. Peers that predate multipath ignore
	// the frame.
	tHello      = 7
	tFin        = 8 // directional write EOF on an owned TLS byte stream
	tFinAck     = 9 // receipt of an optionally acknowledged FIN
	maxEnvelope = 4 << 20
)

var (
	errShortFrame    = errors.New("cdt: short frame")
	errBadFrameLen   = errors.New("cdt: bad frame length")
	errShortEnvelope = errors.New("cdt: short envelope")
	errBadEnvelope   = errors.New("cdt: bad envelope")
)

type frame struct {
	typ byte
	sid uint16
	// seq numbers data frames within a stream. The transports below can be
	// reordered (multiple parallel paths, UDP), so ordering is carried in the
	// frame instead of being assumed from the byte stream.
	seq uint32
	pay []byte
}

func encodeFrame(f frame) []byte {
	b := make([]byte, 11+len(f.pay))
	b[0] = f.typ
	binary.BigEndian.PutUint16(b[1:], f.sid)
	setEncodedSeq(b, f.seq)
	binary.BigEndian.PutUint32(b[7:], uint32(len(f.pay)))
	copy(b[11:], f.pay)
	return b
}

// setEncodedSeq numbers an owned frame immediately before sealing.
func setEncodedSeq(b []byte, seq uint32) {
	binary.BigEndian.PutUint32(b[3:], seq)
}

func decodeFrame(b []byte) (frame, error) {
	if len(b) < 11 {
		return frame{}, errShortFrame
	}
	n := int(binary.BigEndian.Uint32(b[7:]))
	if n < 0 || 11+n > len(b) {
		return frame{}, errBadFrameLen
	}
	return frame{
		typ: b[0],
		sid: binary.BigEndian.Uint16(b[1:]),
		seq: binary.BigEndian.Uint32(b[3:]),
		pay: b[11 : 11+n],
	}, nil
}

type sizeClass struct {
	size   int
	weight int
}

var profiles = map[string][]sizeClass{
	"video": {
		{1400, 98}, {687, 1}, {139, 1},
	},
	"api": {
		{1400, 29}, {687, 14}, {303, 8}, {139, 5},
		{64, 12}, {42, 22}, {48, 10},
	},
	"chat": {
		{1436, 6}, {900, 6}, {520, 8}, {300, 12},
		{180, 20}, {110, 22}, {72, 16}, {48, 10},
	},
	"live": {
		{1400, 66}, {687, 10}, {303, 6}, {139, 5},
		{42, 10}, {48, 3},
	},
	"bulk": {
		{1400, 99}, {687, 1},
	},
}

func sampleSize(list []sizeClass) int {
	total := 0
	for _, c := range list {
		total += c.weight
	}
	if total <= 0 {
		return 0
	}
	r := mrand.IntN(total)
	for _, c := range list {
		r -= c.weight
		if r < 0 {
			return c.size
		}
	}
	return list[len(list)-1].size
}

type Shaper struct {
	PadMin   int
	PadMax   int
	JitterMs int
	Profile  string
	Rate     int
	Modulate bool

	once    sync.Once
	sizes   []sizeClass
	mu      sync.Mutex
	tokens  float64
	last    time.Time
	rateNow float64
	nextAdj time.Time
}

func (s *Shaper) curRate(now time.Time) float64 {
	base := float64(s.Rate)
	if !s.Modulate || base <= 0 {
		return base
	}
	if s.rateNow == 0 || now.After(s.nextAdj) {
		s.rateNow = base * (0.5 + mrand.Float64()*0.5)
		s.nextAdj = now.Add(time.Duration(2+mrand.IntN(16)) * time.Second)
	}
	return s.rateNow
}

func (s *Shaper) setup() {
	if s.Profile == "" {
		return
	}
	if list, ok := profiles[s.Profile]; ok {
		s.sizes = list
	}
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	if n > 1<<15 {
		n = 1 << 15
	}
	return mrand.IntN(n)
}

func (s *Shaper) Wait(n int) {
	s.wait(n, nil)
}

// wait allows a session to release its writer promptly even at low rates.
func (s *Shaper) wait(n int, done <-chan struct{}) bool {
	if s == nil || s.Rate <= 0 {
		return true
	}
	s.mu.Lock()
	now := time.Now()
	rate := s.curRate(now)
	capacity := rate / 10
	if s.last.IsZero() {
		s.tokens = capacity
	} else {
		s.tokens += now.Sub(s.last).Seconds() * rate
	}
	if s.tokens > capacity {
		s.tokens = capacity
	}
	s.last = now
	s.tokens -= float64(n)
	need := -s.tokens
	s.mu.Unlock()
	if need > 0 && rate > 0 {
		timer := time.NewTimer(time.Duration(need / rate * float64(time.Second)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-done:
			return false
		}
	}
	return true
}

func (s *Shaper) padding(n int) int {
	if s == nil || s.Profile == "throughput" {
		return 0
	}
	s.once.Do(s.setup)
	pad := 0
	if len(s.sizes) > 0 {
		target := sampleSize(s.sizes)
		if c := s.FrameChunk(); c > 1024 {
			target = c + 23
		}
		if target > n+32 {
			pad = target - n
		}
	} else if s.PadMax > s.PadMin {
		pad = s.PadMin + randInt(s.PadMax-s.PadMin)
	}
	if s.PadMin > 0 && pad < s.PadMin && s.PadMax > 0 && s.PadMax >= s.PadMin {
		pad = s.PadMin
	}
	if s.PadMax > 0 && pad > s.PadMax {
		pad = s.PadMax
	}
	return max(pad, 0)
}

// envelopePrefix returns header and padding backed by a buffer with room for
// n more bytes. A writer may reuse dst after its transport Write returns.
func envelopePrefix(dst []byte, pad, n int) []byte {
	total := 8 + pad + n
	if cap(dst) < total {
		dst = make([]byte, 8+pad, total)
	} else {
		dst = dst[:8+pad]
	}
	binary.BigEndian.PutUint32(dst[0:], uint32(pad))
	binary.BigEndian.PutUint32(dst[4:], uint32(n))
	if pad > 0 {
		rand.Read(dst[8:])
	}
	return dst
}

func (s *Shaper) Wrap(f []byte) []byte {
	if s == nil {
		return f
	}
	return append(envelopePrefix(nil, s.padding(len(f)), len(f)), f...)
}

func (s *Shaper) sealEnvelope(dst []byte, c *codec, plain []byte) ([]byte, error) {
	n := len(plain) + sealedOverhead
	pad := s.padding(n)
	if n > maxEnvelope || pad > maxEnvelope-n {
		return nil, errBadEnvelope
	}
	return c.sealTo(envelopePrefix(dst, pad, n), plain), nil
}

func (s *Shaper) Unwrap(b []byte) ([]byte, error) {
	if len(b) < 8 {
		return nil, errShortEnvelope
	}
	pad := int(binary.BigEndian.Uint32(b[0:]))
	n := int(binary.BigEndian.Uint32(b[4:]))
	if pad < 0 || n < 0 || 8+pad+n > len(b) {
		return nil, errBadEnvelope
	}
	return b[8+pad : 8+pad+n], nil
}

func (s *Shaper) jitter() {
	if s == nil || s.JitterMs <= 0 {
		return
	}
	time.Sleep(time.Duration(randInt(s.JitterMs)) * time.Millisecond)
}

func (s *Shaper) FrameChunk() int {
	if s == nil {
		return 64 * 1024
	}
	s.once.Do(s.setup)
	best := 0
	for _, c := range s.sizes {
		if c.size > best {
			best = c.size
		}
	}
	if best < 256 || best > 64*1024 {
		return 64 * 1024
	}
	if best > 1024 {
		return best - 14
	}
	return best
}
