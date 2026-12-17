package cdt

import (
	"context"
	"testing"
)

func TestLocalSNIPriorityOrder(t *testing.T) {
	local := []string{"host.example.com"}
	seed := []string{"seed1.example.com", "seed2.example.com"}
	online := []string{"online1.example.com", "online2.example.com"}
	got := LocalSNIPriority(local, seed, online, 10)
	if len(got) != 5 {
		t.Fatalf("got %v", got)
	}
	if got[0] != "host.example.com" {
		t.Fatalf("host-matched name not first: %v", got)
	}
	seen := map[string]bool{}
	for _, d := range got {
		if seen[d] {
			t.Fatalf("duplicate %s", d)
		}
		seen[d] = true
	}
}

func TestLocalSNIPriorityInterleaves(t *testing.T) {
	seed := []string{"s1.example.com", "s2.example.com", "s3.example.com"}
	online := []string{"o1.example.com", "o2.example.com"}
	got := LocalSNIPriority(nil, seed, online, 5)
	want := []string{"s1.example.com", "o1.example.com", "s2.example.com", "o2.example.com", "s3.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order mismatch at %d: got %v want %v", i, got, want)
		}
	}
}

func TestLocalSNIPriorityRespectsLimit(t *testing.T) {
	seed := make([]string, 50)
	for i := range seed {
		seed[i] = "s" + string(rune('a'+i%26)) + ".example.com"
	}
	if got := LocalSNIPriority(nil, seed, nil, 10); len(got) != 10 {
		t.Fatalf("limit ignored: %d", len(got))
	}
}

func TestExcludeSNI(t *testing.T) {
	all := []string{"a.example.com", "b.example.com", "c.example.com"}
	got := excludeSNI(all, []string{"b.example.com"})
	if len(got) != 2 || got[0] != "a.example.com" || got[1] != "c.example.com" {
		t.Fatalf("got %v", got)
	}
	if len(excludeSNI(all, nil)) != 3 {
		t.Fatal("nil drop must not change list")
	}
}

func TestDiscoverLocalSNIRejectsBadIP(t *testing.T) {
	for _, ip := range []string{"", "not-an-ip", "example.com"} {
		if got := DiscoverLocalSNI(context.Background(), ip, "h2", 2); got != nil {
			t.Fatalf("accepted %q -> %v", ip, got)
		}
	}
}
