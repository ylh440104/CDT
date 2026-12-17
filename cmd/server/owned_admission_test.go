package main

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// A bookkeeping holder only. There is no socket, peer input or wire traffic.
type ownedGateFixture struct {
	net.Conn
	mu       sync.Mutex
	closed   chan struct{}
	stop     sync.Once
	deadline time.Time
	fail     bool
}

func fakeOwnedGateSocket() *ownedGateFixture { return &ownedGateFixture{closed: make(chan struct{})} }
func (f *ownedGateFixture) Close() error     { f.stop.Do(func() { close(f.closed) }); return nil }
func (f *ownedGateFixture) SetDeadline(v time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("fixture deadline failure")
	}
	f.deadline = v
	return nil
}
func gateUsage(g *ownedServerGate) (active, pending, ips int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.active), g.pending, len(g.byIP)
}

func TestOwnedServerGateClockAndIndependentCharges(t *testing.T) {
	clock := time.Unix(3737, 24)
	g := newOwnedServerGate(1, 2, 1, 10*time.Second)
	defer g.stop()
	a := fakeOwnedGateSocket()
	x, err := g.admit(a, "fixture-A", clock)
	if err != nil {
		t.Fatal(err)
	}
	defer x.release()
	if x.deadline != clock.Add(10*time.Second) || a.deadline != x.deadline {
		t.Fatal("setup clock not anchored")
	}
	if busy, err := g.admit(fakeOwnedGateSocket(), "fixture-B", clock); busy != nil || err == nil {
		t.Fatal("pending quota")
	}
	x.authenticated()
	x.authenticated()
	if busy, err := g.admit(fakeOwnedGateSocket(), "fixture-A", clock); busy != nil || err == nil {
		t.Fatal("IP quota")
	}
	y, err := g.admit(fakeOwnedGateSocket(), "fixture-B", clock)
	if err != nil {
		t.Fatal(err)
	}
	defer y.release()
	y.authenticated()
	if busy, err := g.admit(fakeOwnedGateSocket(), "fixture-C", clock); busy != nil || err == nil {
		t.Fatal("active quota")
	}
	x.release()
	x.release()
	y.release()
	if n, p, ip := gateUsage(g); n != 0 || p != 0 || ip != 0 {
		t.Fatal("quota did not return exactly once")
	}
}

func TestOwnedServerGateDeadlineSetupFailureAndStop(t *testing.T) {
	g := newOwnedServerGate(2, 2, 2, time.Second)
	x := fakeOwnedGateSocket()
	x.fail = true
	if admitted, err := g.admit(x, "fixture-A", time.Now()); admitted != nil || err == nil {
		t.Fatal("deadline initialization")
	}
	select {
	case <-x.closed:
	default:
		t.Fatal("failed setup was not closed")
	}
	if a, p, ips := gateUsage(g); a != 0 || p != 0 || ips != 0 {
		t.Fatal("setup failure leaked capacity")
	}
	for _, ip := range []string{"fixture-A", "fixture-B"} {
		f := fakeOwnedGateSocket()
		a, err := g.admit(f, ip, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		go func() { <-f.closed; a.release() }()
	}
	g.stop()
	if a, p, ips := gateUsage(g); a != 0 || p != 0 || ips != 0 {
		t.Fatal("stop did not join holders")
	}
	if a, err := g.admit(fakeOwnedGateSocket(), "fixture-C", time.Now()); a != nil || err == nil {
		t.Fatal("stopped gate reopened")
	}
}
