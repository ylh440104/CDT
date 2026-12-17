package main

import (
	"net/netip"
	"testing"

	"cdt/core"
)

func TestUDPAssociationSourceStaysBound(t *testing.T) {
	r := &udpRelay{peer: netip.MustParseAddr("127.0.0.1")}
	first := netip.MustParseAddrPort("127.0.0.1:50001")
	if !r.acceptSource(first) || !r.acceptSource(first) || r.clientAddr() != first {
		t.Fatal("association rejected its established endpoint")
	}
	if r.acceptSource(netip.MustParseAddrPort("127.0.0.1:50002")) {
		t.Fatal("association changed its UDP endpoint")
	}
}

func TestUDPAssociationReplacementAndBound(t *testing.T) {
	addr := "127.0.0.1:5353"
	old, current := &cdt.Stream{}, &cdt.Stream{}
	r := &udpRelay{streams: map[string]*cdt.Stream{addr: current}}
	r.forget(addr, old)
	if r.streams[addr] != current {
		t.Fatal("retiring a stream deleted its replacement")
	}
	for i := 0; i < maxUDPAssociationTargets-1; i++ {
		r.streams[string(rune(i))] = &cdt.Stream{}
	}
	if got := r.stream("127.0.0.1:5354"); got != nil {
		t.Fatal("opened past destination cap")
	}
	if got := r.stream(addr); got != current {
		t.Fatal("cap affected an established destination")
	}
}
