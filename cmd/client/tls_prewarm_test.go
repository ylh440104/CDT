package main

import "testing"

func TestCanPrewarmOwnedTLS(t *testing.T) {
	base := config{transport: "tls", eps: []string{"127.0.0.1:8443"}, conns: 1}
	if !canPrewarmOwnedTLS(base) {
		t.Fatal("single dedicated TLS client rejected")
	}
	for _, mutate := range []func(*config){
		func(c *config) { c.transport = "h2" },
		func(c *config) { c.eps = nil },
		func(c *config) { c.eps = append(c.eps, "127.0.0.1:8444") },
		func(c *config) { c.conns = 2 },
		func(c *config) { c.noReuse = true },
		func(c *config) { c.upEps = []string{"127.0.0.1:8444"} },
	} {
		c := base
		mutate(&c)
		if canPrewarmOwnedTLS(c) {
			t.Fatal("prewarm accepted outside scoped layout")
		}
	}
}
