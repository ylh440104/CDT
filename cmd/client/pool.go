package main

import (
	"errors"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"cdt/core"
)

type health struct {
	lat  time.Duration
	dead time.Time
	fail int
}

type slot struct {
	mu sync.Mutex
	s  *cdt.Session
}

type tunnel struct {
	cfg       config
	tlsCache  *scopedSessionCache
	mu        sync.Mutex
	pool      []*slot
	rr        uint
	sniIdx    int
	up        *tunnel
	hp        map[string]*health
	socksUser string
	socksPass string
	probeOnce sync.Once
	pick      string
}

func newTunnel(cfg config) *tunnel {
	return &tunnel{cfg: cfg, tlsCache: newScopedSessionCache(), hp: make(map[string]*health), socksUser: cfg.socksUser, socksPass: cfg.socksPass}
}

// resolveTransport picks a working transport for auto mode. Preferred order is
// quic (fixed-rate Brutal controller, fastest on lossy mobile links), then udp2
// (WebRTC shaped), then h2. Each candidate is probed once and the answer is
// cached, so a client that runs for hours pays for this only once.
func (t *tunnel) resolveTransport(server string) string {
	if len(t.cfg.eps) == 0 {
		return "h2"
	}
	t.probeOnce.Do(func() {
		if t.cfg.quicServer != "" {
			if err := cdt.ProbeQUIC(t.cfg.quicServer, t.cfg.sni, 4*time.Second, loadPin(t.cfg.pin, t.cfg.tofu).verify); err == nil {
				t.pick = "quic"
				log.Printf("cdt: quic probe ok, using quic")
				return
			} else {
				log.Printf("cdt: quic probe failed (%v)", err)
			}
		}
		if err := cdt.ProbeUDP2(server, t.cfg.secret, 3*time.Second); err == nil {
			t.pick = "udp2"
			log.Printf("cdt: udp2 probe ok, using udp2")
			return
		} else {
			log.Printf("cdt: udp2 probe failed (%v), falling back to h2", err)
		}
		t.pick = "h2"
	})
	if t.pick == "" {
		return "h2"
	}
	return t.pick
}

func (t *tunnel) pickSNI() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.cfg.sniPool[t.sniIdx%len(t.cfg.sniPool)]
	t.sniIdx++
	return s
}

func pickEndpoint(eps []string, hp map[string]*health, now time.Time) string {
	if len(eps) == 0 {
		return ""
	}
	best := ""
	var bestLat time.Duration
	for _, ep := range eps {
		h := hp[ep]
		if h == nil || h.dead.After(now) {
			continue
		}
		if best == "" || h.lat < bestLat {
			best, bestLat = ep, h.lat
		}
	}
	if best != "" {
		return best
	}
	for _, ep := range eps {
		if h := hp[ep]; h == nil || !h.dead.After(now) {
			return ep
		}
	}
	return eps[int(now.UnixNano())%len(eps)]
}

func parsePortRange(s string) (int, int, bool) {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(strings.TrimSpace(lo))
	b, err2 := strconv.Atoi(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
		return 0, 0, false
	}
	return a, b, true
}

func backoff(fail int) time.Duration {
	if fail < 1 {
		fail = 1
	}
	if fail > 6 {
		fail = 6
	}
	return time.Duration(1<<fail) * 15 * time.Second
}

func (t *tunnel) pickEndpoint() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return pickEndpoint(t.cfg.eps, t.hp, time.Now())
}

// pickEndpointExcluding prefers healthy endpoints that have not been tried in
// this attempt, so one dead address cannot be selected repeatedly.
func (t *tunnel) pickEndpointExcluding(tried map[string]bool) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	best := ""
	var bestLat time.Duration
	now := time.Now()
	for _, ep := range t.cfg.eps {
		if tried[ep] {
			continue
		}
		h := t.hp[ep]
		if h != nil && h.dead.After(now) {
			continue
		}
		if best == "" {
			best = ep
			if h != nil {
				bestLat = h.lat
			}
			continue
		}
		if h != nil && h.lat > 0 && (bestLat == 0 || h.lat < bestLat) {
			best, bestLat = ep, h.lat
		}
	}
	if best != "" {
		return best
	}
	for _, ep := range t.cfg.eps {
		if !tried[ep] {
			return ep
		}
	}
	return ""
}

func (t *tunnel) markFail(ep string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.hp[ep]
	if h == nil {
		h = &health{}
		t.hp[ep] = h
	}
	h.fail++
	h.dead = time.Now().Add(backoff(h.fail))
}

func (t *tunnel) markOK(ep string, lat time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.hp[ep]
	if h == nil {
		h = &health{}
		t.hp[ep] = h
	}
	h.fail = 0
	h.dead = time.Time{}
	if lat > 0 {
		h.lat = lat
	}
}

func (t *tunnel) get() (*cdt.Session, error) {
	n := t.cfg.conns
	if n < 1 {
		n = 1
	}
	t.mu.Lock()
	if len(t.pool) != n {
		pool := make([]*slot, n)
		for i := range pool {
			pool[i] = &slot{}
		}
		t.pool = pool
	}
	idx := int(t.rr) % n
	t.rr++
	sl := t.pool[idx]
	t.mu.Unlock()

	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.s != nil {
		select {
		case <-sl.s.Closed():
			sl.s = nil
		default:
			if !sl.s.Retired() {
				return sl.s, nil
			}
			sl.s.Close()
			sl.s = nil
		}
	}
	var lastErr error
	tried := make(map[string]bool, len(t.cfg.eps))
	for i := 0; i < 3; i++ {
		ep := t.pickEndpointExcluding(tried)
		if ep == "" {
			if lastErr != nil {
				break
			}
			return nil, errors.New("cdt: no endpoint")
		}
		tried[ep] = true
		s, err := t.dial(ep)
		if err != nil {
			// Endpoint strings may contain identifying hostnames or credentials;
			// logs expose only the attempt number, never the endpoint itself.
			log.Printf("cdt: connection attempt %d failed", i+1)
			t.markFail(ep)
			lastErr = err
			continue
		}
		t.markOK(ep, 0)
		sl.s = s
		return s, nil
	}
	return nil, lastErr
}
