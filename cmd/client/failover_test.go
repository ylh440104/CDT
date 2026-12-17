package main

import (
	"testing"
	"time"
)

func TestPickExcludingSkipsTried(t *testing.T) {
	tun := newTunnel(config{eps: []string{"a:1", "b:1", "c:1"}})
	first := tun.pickEndpointExcluding(map[string]bool{})
	if first == "" {
		t.Fatal("no endpoint picked")
	}
	second := tun.pickEndpointExcluding(map[string]bool{first: true})
	if second == "" || second == first {
		t.Fatalf("second pick repeated or empty: %q", second)
	}
	third := tun.pickEndpointExcluding(map[string]bool{first: true, second: true})
	if third == "" || third == first || third == second {
		t.Fatalf("third pick repeated: %q", third)
	}
	if got := tun.pickEndpointExcluding(map[string]bool{first: true, second: true, third: true}); got != "" {
		t.Fatalf("should be exhausted, got %q", got)
	}
}

func TestPickExcludingSkipsDead(t *testing.T) {
	tun := newTunnel(config{eps: []string{"dead:1", "live:1"}})
	tun.hp["dead:1"] = &health{dead: time.Now().Add(time.Minute)}
	if got := tun.pickEndpointExcluding(map[string]bool{}); got != "live:1" {
		t.Fatalf("picked dead endpoint: %q", got)
	}
}

func TestPickExcludingFallsBackWhenAllDead(t *testing.T) {
	tun := newTunnel(config{eps: []string{"only:1"}})
	tun.hp["only:1"] = &health{dead: time.Now().Add(time.Minute)}
	if got := tun.pickEndpointExcluding(map[string]bool{}); got != "only:1" {
		t.Fatalf("should still try a dead endpoint as last resort, got %q", got)
	}
}

func TestPickExcludingPrefersLowLatency(t *testing.T) {
	tun := newTunnel(config{eps: []string{"slow:1", "fast:1"}})
	tun.hp["slow:1"] = &health{lat: 300 * time.Millisecond}
	tun.hp["fast:1"] = &health{lat: 20 * time.Millisecond}
	if got := tun.pickEndpointExcluding(map[string]bool{}); got != "fast:1" {
		t.Fatalf("picked slow endpoint: %q", got)
	}
	if got := tun.pickEndpointExcluding(map[string]bool{"fast:1": true}); got != "slow:1" {
		t.Fatalf("did not fall back to slow: %q", got)
	}
}
