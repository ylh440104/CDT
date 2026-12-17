package cdt

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestOwnedRelayBudgetValidation(t *testing.T) {
	for _, p := range [][2]int{{0, 1}, {1, 0}, {2, 1}, {1025, 4096}, {1, 4097}, {-1, 1}} {
		if g, err := NewOwnedRelayBudget(p[0], p[1]); g != nil || err == nil {
			t.Fatal("unsupported budget")
		}
	}
	g, err := NewOwnedRelayBudget(DefaultOwnedSessionRelays, DefaultOwnedListenerRelays)
	if err != nil || g.perSession != 64 || cap(g.total) != 512 {
		t.Fatal("default owned budgets", err)
	}
}

func TestOwnedRelayBudgetSeparateHolders(t *testing.T) {
	g, _ := NewOwnedRelayBudget(2, 3)
	a, b := make(chan struct{}, 2), make(chan struct{}, 2)
	x, y, z := g.acquire(a), g.acquire(a), g.acquire(b)
	if x == nil || y == nil || z == nil || g.acquire(a) != nil || g.acquire(b) != nil || len(b) != 1 {
		t.Fatal("the per-session cap and shared cap must be independent")
	}
	x.release()
	x.release()
	next := g.acquire(b)
	if next == nil || len(g.total) != 3 {
		t.Fatal("whole quota not recovered")
	}
	next.release()
	y.release()
	z.release()
	if len(a) != 0 || len(b) != 0 || len(g.total) != 0 {
		t.Fatal("released budget still charged")
	}
}

func TestOwnedRelayBudgetHoldsUntilWorkerEnds(t *testing.T) {
	g, _ := NewOwnedRelayBudget(1, 1)
	a := make(chan struct{}, 1)
	for _, reason := range []string{"finished", "target dial did not start", "session closed"} {
		t.Run(reason, func(t *testing.T) {
			var w sync.WaitGroup
			seen, leave := make(chan struct{}), make(chan struct{})
			if !g.start(a, &w, func() { close(seen); <-leave }) {
				t.Fatal("cannot start authorized holder")
			}
			<-seen
			if len(g.total) != 1 || len(a) != 1 {
				t.Fatal("unfinished child work released a permit")
			}
			close(leave)
			w.Wait()
			if len(g.total) != 0 || len(a) != 0 {
				t.Fatal("worker return did not release both permits")
			}
		})
	}
}

func TestOwnedRelayCloseDoesNotBlockOnQueueState(t *testing.T) {
	s := &Session{closed: make(chan struct{}), sendCh: make(chan outFrame, 1)}
	st := &Stream{s: s, id: 1}
	if !s.enqueueOwnedClose(st) || len(s.sendCh) != 1 {
		t.Fatal("normal close control missing")
	}
	if s.enqueueOwnedClose(st) {
		t.Fatal("bounded queue accepted extra control")
	}
	queued := <-s.sendCh
	if queued.stream != st || queued.plain[0] != tClose {
		t.Fatal("close type not preserved")
	}
	s.abortOwnedQueue()
	select {
	case <-s.closed:
	default:
		t.Fatal("queue failure did not close")
	}
	if !s.enqueueOwnedClose(st) || len(s.sendCh) != 0 {
		t.Fatal("already-closed session received work")
	}
}

func TestOwnedRelayTargetAndCancelledDial(t *testing.T) {
	for _, f := range []struct{ source, network, target string }{
		{"127.0.0.1:1301", "tcp", "127.0.0.1:1301"},
		{"service.internal:80", "tcp", "service.internal:80"},
		{"udp://[::1]:53", "udp", "[::1]:53"},
	} {
		a, b, e := ownedTarget(f.source)
		if e != nil || a != f.network || b != f.target {
			t.Fatal("normal destination changed")
		}
	}
	if _, _, err := ownedTarget(":443"); err == nil {
		t.Fatal("a target must specify a host")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ownedConnect(ctx, "127.0.0.1:1301", func(ctx context.Context, _, _ string) (net.Conn, error) {
		t.Fatal("cancelled dial should not invoke a dialer")
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled state", err)
	}
	sentinel := errors.New("fixture destination unavailable")
	_, err = ownedConnect(context.Background(), "127.0.0.1:1301", func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != "127.0.0.1:1301" {
			t.Fatal("ordinary destination changed")
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > ownedDialTimeout || time.Until(deadline) <= 0 {
			t.Fatal("outbound setup deadline")
		}
		return nil, sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatal("dial failure was ignored")
	}
}

type expiredOwnedSetupConn struct {
	net.Conn
	closed bool
}

func (f *expiredOwnedSetupConn) Close() error { f.closed = true; return nil }

func TestOwnedSetupPastDeadlineDoesNotStartTLS(t *testing.T) {
	raw := new(expiredOwnedSetupConn)
	if s, err := NewOwnedServerSessionTLS(tls.Server(raw, &tls.Config{}), &Shaper{Profile: "throughput"}, nil, time.Now().Add(-time.Second)); s != nil || err == nil || !raw.closed {
		t.Fatal("already ended setup call did not fail closed")
	}
}
