package main

import (
	"strings"

	"cdt/core"
)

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
