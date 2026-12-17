package cdt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

func DeriveRoundKey(master []byte, round int64) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("cdt-rotate-v1"))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(round))
	m.Write(b[:])
	return m.Sum(nil)
}

type rotation struct {
	master []byte
	period time.Duration
	window int
	now    func() time.Time

	mu      sync.Mutex
	round   int64
	keys    [][]byte
	ids     [][SecretIDLen]byte
	current int
}

func newRotation(master []byte, period time.Duration, window int) *rotation {
	if period <= 0 {
		period = 24 * time.Hour
	}
	if window < 0 {
		window = 0
	}
	if window > 8 {
		window = 8
	}
	return &rotation{master: master, period: period, window: window, now: time.Now}
}

func (r *rotation) refresh(now time.Time) {
	round := now.UnixNano() / int64(r.period)
	r.mu.Lock()
	defer r.mu.Unlock()
	if round == r.round && len(r.keys) > 0 {
		return
	}
	keys := make([][]byte, 0, 2*r.window+1)
	ids := make([][SecretIDLen]byte, 0, 2*r.window+1)
	for d := -r.window; d <= r.window; d++ {
		k := DeriveRoundKey(r.master, round+int64(d))
		keys = append(keys, k)
		ids = append(ids, SecretID(k))
	}
	r.round = round
	r.keys = keys
	r.ids = ids
	r.current = r.window
}

func (r *rotation) snapshot(now time.Time) (keys [][]byte, ids [][SecretIDLen]byte, cur int) {
	r.refresh(now)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys, r.ids, r.current
}

func RotatingSecrets(master []byte, period time.Duration, window int) (*SecretSet, error) {
	if len(master) < 16 {
		return nil, errSecretShort
	}
	rot := newRotation(master, period, window)
	s := &SecretSet{rotate: rot}

	s.Keys()
	return s, nil
}

func (s *SecretSet) Round() int64 {
	if s == nil || s.rotate == nil {
		return 0
	}
	s.rotate.refresh(s.rotate.now())
	s.rotate.mu.Lock()
	defer s.rotate.mu.Unlock()
	return s.rotate.round
}

func (s *SecretSet) setClock(fn func() time.Time) {
	if s != nil && s.rotate != nil {
		s.rotate.mu.Lock()
		s.rotate.now = fn
		s.rotate.round = 0
		s.rotate.mu.Unlock()
	}
}
