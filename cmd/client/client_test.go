package main

import (
	"net"
	"testing"
	"time"
)

func TestPickEndpointPrefersLatency(t *testing.T) {
	now := time.Now()
	hp := map[string]*health{
		"a": {lat: 90 * time.Millisecond},
		"b": {lat: 20 * time.Millisecond},
	}
	if got := pickEndpoint([]string{"a", "b"}, hp, now); got != "b" {
		t.Fatalf("got %q", got)
	}
}

func TestPickEndpointSkipsDead(t *testing.T) {
	now := time.Now()
	hp := map[string]*health{
		"a": {lat: 1 * time.Millisecond, dead: now.Add(time.Minute)},
		"b": {lat: 500 * time.Millisecond},
	}
	if got := pickEndpoint([]string{"a", "b"}, hp, now); got != "b" {
		t.Fatalf("got %q", got)
	}
}

func TestPickEndpointAllDead(t *testing.T) {
	now := time.Now()
	hp := map[string]*health{
		"a": {dead: now.Add(time.Minute)},
		"b": {dead: now.Add(time.Minute)},
	}
	if got := pickEndpoint([]string{"a", "b"}, hp, now); got == "" {
		t.Fatal("must fall back to some endpoint")
	}
}

func TestPickEndpointEmpty(t *testing.T) {
	if got := pickEndpoint(nil, nil, time.Now()); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestPickEndpointUnknownIsHealthy(t *testing.T) {
	if got := pickEndpoint([]string{"x"}, map[string]*health{}, time.Now()); got != "x" {
		t.Fatalf("got %q", got)
	}
}

func TestBackoffGrows(t *testing.T) {
	prev := time.Duration(0)
	for fail := 1; fail <= 10; fail++ {
		d := backoff(fail)
		if d < prev {
			t.Fatalf("fail=%d d=%v prev=%v", fail, d, prev)
		}
		if d > 16*time.Minute {
			t.Fatalf("fail=%d d=%v too large", fail, d)
		}
		prev = d
	}
}

func TestUDPHeaderRoundTrip(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:53", "[::1]:53", "example.com:443"} {
		h := buildUDPHeader(addr)
		if h == nil {
			t.Fatalf("build failed for %s", addr)
		}
		got, payload, ok := parseUDPHeader(append(h, 1, 2, 3))
		if !ok {
			t.Fatalf("parse failed for %s", addr)
		}
		if got != addr {
			t.Fatalf("got %q want %q", got, addr)
		}
		if len(payload) != 3 {
			t.Fatalf("payload %v", payload)
		}
	}
}

func TestUDPHeaderRejectsMalformed(t *testing.T) {
	cases := [][]byte{
		nil,
		{0, 0, 0},
		{0, 0, 1, 1, 127},
		{0, 0, 0, 3, 9},
		{0, 0, 0, 9, 1, 2, 3, 4},
		{0, 0, 0, 1, 127, 0, 0},
	}
	for _, c := range cases {
		if _, _, ok := parseUDPHeader(c); ok {
			t.Fatalf("accepted malformed %v", c)
		}
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" a , b ,, c ")
	if len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("got %v", got)
	}
	if len(splitList("")) != 0 {
		t.Fatal("empty must be empty")
	}
}

func TestReadAddrRejectsBadAtyp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := readAddr(nil, 9); err == nil {
		t.Fatal("expected error")
	}
}
