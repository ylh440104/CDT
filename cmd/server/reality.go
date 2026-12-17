package main

import (
	"strings"

	"cdt/core"
)

// realityNames are the hostnames whose TLS traffic is relayed to the real site
// when the visitor is not an authenticated client.
//
// These are mainland sites on purpose. Borrowing an international name is worse
// than useless here: the connection goes to a small Hong Kong host, so a prober
// comparing SNI with address ownership sees "apple.com served from a Cloudie
// /22" and concludes proxy immediately. Worse, mainland users reach those names
// only through a proxy, so the name itself is a signal. A mainland name is an
// ordinary connection for a mainland client, and large mainland CDNs keep Hong
// Kong edges, so the pairing raises no question.
//
// Only names this server can actually reach belong here: a relay that cannot
// connect looks worse than no fallback at all.
func realityNames(extra string) []string {
	base := cdt.BuiltinSNISeed
	out := make([]string, 0, len(base)+8)
	seen := map[string]bool{}
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range base {
		add(n)
	}
	for _, n := range strings.Split(extra, ",") {
		add(n)
	}
	return out
}

func isRealityName(list []string, sni string) bool {
	sni = strings.ToLower(strings.TrimSpace(sni))
	if sni == "" {
		return false
	}
	for _, n := range list {
		if n == sni {
			return true
		}
	}
	return false
}
