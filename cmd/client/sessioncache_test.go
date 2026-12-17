package main

import (
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestScopedCacheSeparatesScopes(t *testing.T) {
	base := newScopedSessionCache()
	state, err := utls.NewResumptionState([]byte("ticket"), &utls.SessionState{})
	if err != nil {
		t.Fatal(err)
	}
	a := base.For("ech-a", "sni.example")
	b := base.For("ech-b", "sni.example")
	c := base.For("ech-a", "other.example")

	a.Put("host:443", state)
	if _, ok := a.Get("host:443"); !ok {
		t.Fatal("same scope lost the ticket")
	}
	if _, ok := b.Get("host:443"); ok {
		t.Fatal("ticket leaked across different ECH config")
	}
	if _, ok := c.Get("host:443"); ok {
		t.Fatal("ticket leaked across different SNI")
	}
}

func TestScopedCacheSharesBackingStore(t *testing.T) {
	base := newScopedSessionCache()
	state, err := utls.NewResumptionState([]byte("ticket"), &utls.SessionState{})
	if err != nil {
		t.Fatal(err)
	}
	first := base.For("", "sni.example")
	second := base.For("", "sni.example")
	first.Put("host:443", state)
	if _, ok := second.Get("host:443"); !ok {
		t.Fatal("separate handles must share the same underlying cache")
	}
}
