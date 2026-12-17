package main

import (
	"errors"
	"net"
	"sync"
	"time"
)

var errOwnedAdmission = errors.New("cdt: dedicated TLS admission unavailable")

type ownedServerGate struct {
	mu                                    sync.Mutex
	active                                map[*ownedServerLease]struct{}
	byIP                                  map[string]int
	pending, maxIP, maxActive, maxPending int
	setup                                 time.Duration
	stopped                               bool
	all                                   sync.WaitGroup
}

type ownedServerLease struct {
	gate     *ownedServerGate
	raw      net.Conn
	ip       string
	deadline time.Time
	pending  bool
	done     sync.Once
}

func newOwnedServerGate(maxIP, maxActive, maxPending int, setup time.Duration) *ownedServerGate {
	return &ownedServerGate{maxIP: maxIP, maxActive: maxActive, maxPending: maxPending, setup: setup,
		active: make(map[*ownedServerLease]struct{}), byIP: make(map[string]int)}
}

func (g *ownedServerGate) admit(raw net.Conn, ip string, accepted time.Time) (*ownedServerLease, error) {
	g.mu.Lock()
	if g.stopped || len(g.active) >= g.maxActive || g.pending >= g.maxPending || g.byIP[ip] >= g.maxIP || g.setup <= 0 {
		g.mu.Unlock()
		raw.Close()
		return nil, errOwnedAdmission
	}
	q := &ownedServerLease{gate: g, raw: raw, ip: ip, deadline: accepted.Add(g.setup), pending: true}
	g.active[q] = struct{}{}
	g.byIP[ip]++
	g.pending++
	g.all.Add(1)
	g.mu.Unlock()

	if err := raw.SetDeadline(q.deadline); err != nil {
		q.release()
		return nil, err
	}
	return q, nil
}

func (q *ownedServerLease) releasePendingLocked() {
	if q.pending {
		q.pending = false
		q.gate.pending--
	}
}

func (q *ownedServerLease) authenticated() {
	q.gate.mu.Lock()
	q.releasePendingLocked()
	q.gate.mu.Unlock()
}

func (q *ownedServerLease) release() {
	q.done.Do(func() {
		q.raw.Close()
		g := q.gate
		g.mu.Lock()
		q.releasePendingLocked()
		delete(g.active, q)
		if g.byIP[q.ip] <= 1 {
			delete(g.byIP, q.ip)
		} else {
			g.byIP[q.ip]--
		}
		g.mu.Unlock()
		g.all.Done()
	})
}

func (g *ownedServerGate) stop() {
	g.mu.Lock()
	g.stopped = true
	live := make([]*ownedServerLease, 0, len(g.active))
	for q := range g.active {
		live = append(live, q)
	}
	g.mu.Unlock()
	for _, q := range live {
		q.raw.Close()
	}

	g.all.Wait()
}
