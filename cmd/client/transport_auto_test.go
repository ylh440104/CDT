package main

import (
	"testing"
	"time"
)

func TestResolveTransportFallsBackWhenUDPUnreachable(t *testing.T) {
	cfg := config{
		eps:       []string{"127.0.0.1:1"},
		transport: "auto",
		secret:    "probe-test-secret",
	}
	tn := newTunnel(cfg)
	start := time.Now()
	got := tn.resolveTransport("127.0.0.1:1")
	elapsed := time.Since(start)
	if got != "h2" {
		t.Fatalf("expected fallback to h2, got %q", got)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("probe took too long: %v", elapsed)
	}
}

func TestResolveTransportProbesOnlyOnce(t *testing.T) {
	cfg := config{
		eps:       []string{"127.0.0.1:1"},
		transport: "auto",
		secret:    "probe-test-secret",
	}
	tn := newTunnel(cfg)
	first := tn.resolveTransport("127.0.0.1:1")
	start := time.Now()
	second := tn.resolveTransport("127.0.0.1:1")
	elapsed := time.Since(start)
	if first != second {
		t.Fatalf("transport changed between calls: %q then %q", first, second)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("second call re-probed, took %v", elapsed)
	}
}

func TestResolveTransportWithoutEndpoints(t *testing.T) {
	tn := newTunnel(config{transport: "auto"})
	if got := tn.resolveTransport("127.0.0.1:1"); got != "h2" {
		t.Fatalf("expected h2 with no endpoints, got %q", got)
	}
}
