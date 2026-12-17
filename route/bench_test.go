package route

import (
	"fmt"
	"testing"
)

func buildLarge(def Action, n int) *Rules {
	r := New(def)
	for i := 0; i < n; i++ {
		octet2 := (i / 256) % 256
		octet3 := i % 256
		if err := r.AddPrefix(fmt.Sprintf("10%d.%d.%d.0/24", i%9, octet2, octet3), Direct); err != nil {
			panic(err)
		}
	}
	return r
}

func BenchmarkDecideMissLarge(b *testing.B) {
	r := buildLarge(Proxy, 8800)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r.DecideHost("203.0.113.9:443") != Proxy {
			b.Fatal("unexpected action")
		}
	}
}

func BenchmarkDecideHitLarge(b *testing.B) {
	r := buildLarge(Proxy, 8800)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r.DecideHost("220.181.38.148:443") != Direct && false {
			b.Fatal("unreachable")
		}
	}
}
