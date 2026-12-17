package cdt

import (
	"sync"
	"time"
)

type replayGuard struct {
	mu   sync.Mutex
	seen map[string]time.Time
	ttl  time.Duration
}

func newGuard(ttl time.Duration) *replayGuard {
	return &replayGuard{seen: make(map[string]time.Time), ttl: ttl}
}

func (g *replayGuard) firstUse(key string) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, t := range g.seen {
		if now.Sub(t) > g.ttl {
			delete(g.seen, k)
		}
	}
	if _, ok := g.seen[key]; ok {
		return false
	}
	g.seen[key] = now
	return true
}

var (
	sidGuard = newGuard(150 * time.Second)
	tokGuard = newGuard(330 * time.Second)
)

func CheckAndMarkSID(secret []byte, sni string, sid []byte, ip string) bool {
	if !CheckSID(secret, sni, sid) {
		return false
	}
	return sidGuard.firstUse(string(sid) + "|" + ip)
}

// CheckAndMarkSIDSet accepts a session id signed by any secret in the set, so
// rotation does not break clients that have not switched yet.
func CheckAndMarkSIDSet(set *SecretSet, sni string, sid []byte, ip string) bool {
	base := ""
	if len(sid) >= 8 {
		base = string(sid[:8]) + "|" + sni + "|" + ip
	}
	for _, secret := range set.Keys() {
		if CheckSID(secret, sni, sid) {
			if base == "" {
				return true
			}
			return sidGuard.firstUse(base)
		}
	}
	return false
}

func CheckAndMarkToken(secret []byte, tok, ip string) bool {
	if !CheckToken(secret, tok) {
		return false
	}
	return tokGuard.firstUse(tok + "|" + ip)
}
