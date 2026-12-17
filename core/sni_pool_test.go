package cdt

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSNINormalize(t *testing.T) {
	for input, want := range map[string]string{
		" WWW.Example.COM. ":             "www.example.com",
		"xn--bcher-kva.de":               "xn--bcher-kva.de",
		"https://example.com":            "",
		"example.com:443":                "",
		"localhost":                      "",
		"127.0.0.1":                      "",
		"::1":                            "",
		"*.example.com":                  "",
		"-bad.example.com":               "",
		"bad_.example.com":               "",
		"bad..example.com":               "",
		"com.cn":                         "",
		strings.Repeat("a", 64) + ".com": "",
	} {
		if got := normalizeSNI(input); got != want {
			t.Errorf("normalize(%q)=%q want %q", input, got, want)
		}
	}
}

func TestSNIPickEmptyAndDeterministic(t *testing.T) {
	if PickSNI("secret", "h2", nil) != "" {
		t.Fatal("empty pool must not fall back to builtins")
	}
	pool := []string{"a.example.com", "b.example.com", "c.example.com"}
	if PickSNI("secret", "h2", pool) != PickSNI("secret", "h2", pool) {
		t.Fatal("selection changed for identical inputs")
	}
	if _, err := RandomSNI(nil); err == nil {
		t.Fatal("random empty pool must fail")
	}
	for i := 0; i < 20; i++ {
		got, err := RandomSNI(pool)
		if err != nil || got != pool[0] && got != pool[1] && got != pool[2] {
			t.Fatalf("random selection: %q %v", got, err)
		}
	}
}

func TestSNIMergeValidation(t *testing.T) {
	got := MergeSNI([]string{"a.example.com", "B.example.com", "127.0.0.1"}, []string{"a.example.com.", "*.example.com"})
	want := []string{"a.example.com", "b.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSNIProbeCancellationAndConcurrency(t *testing.T) {
	var domains []string
	for i := 0; i < 50; i++ {
		domains = append(domains, fmt.Sprintf("s%d.example.com", i))
	}
	var active, peak, calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := probeSNIWith(ctx, domains, "h2", 3, func(ctx context.Context, _, _ string) bool {
		calls.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		<-ctx.Done()
		return false
	})
	if len(got) != 0 || calls.Load() > 3 || peak.Load() > 3 || active.Load() != 0 {
		t.Fatalf("got=%v calls=%d peak=%d active=%d", got, calls.Load(), peak.Load(), active.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatal("probe did not honor total deadline")
	}
}

func TestSNIPublicAddress(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.2", "169.254.169.254", "100.64.1.1", "::1", "fc00::1", "::ffff:127.0.0.1", "2001:db8::1", "224.0.0.1"} {
		if publicSNIAddress(netip.MustParseAddr(addr)) {
			t.Errorf("accepted non-public %s", addr)
		}
	}
	if !publicSNIAddress(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("rejected public address")
	}
}
