package cdt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSNIRankParser(t *testing.T) {
	data := "1,Example.com\n9,example.com\n2,api.example.co.uk\n0,invalid.com\n3,127.0.0.1\n4,*.example.com\n5,local\n"
	got, err := parseSNIRanks(strings.NewReader(data), 100)
	want := map[string]int{"example.com": 1, "api.example.co.uk": 2}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v err=%v", got, err)
	}
	if _, err := parseSNIRanks(strings.NewReader("1,example.com,extra\n"), 10); err == nil {
		t.Fatal("accepted malformed CSV")
	}
	if _, err := parseSNIRanks(strings.NewReader("0,127.0.0.1\n"), 10); err == nil {
		t.Fatal("accepted empty valid rank set")
	}
}

func TestSNIExactIntersection(t *testing.T) {
	primary := map[string]int{"example.com": 1, "api.example.co.uk": 2, "fake.api.other.com": 3, "b.example.com": 4}
	secondary := map[string]int{"example.com": 7, "api.example.co.uk": 8, "other.com": 9, "b.example.com": 10}
	got := intersectSNIRanks(primary, secondary, 10)
	want := []string{"example.com", "api.example.co.uk"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v want=%v", got, want)
	}
	if len(intersectSNIRanks(primary, secondary, 1)) != 1 {
		t.Fatal("candidate limit ignored")
	}
}

func TestSNICacheIsolation(t *testing.T) {
	opts, err := normalizeDiscoveryOptions(SNIDiscoveryOptions{ALPN: "h2", CacheDir: filepath.Join(t.TempDir(), "nested")})
	if err != nil {
		t.Fatal(err)
	}
	result := &SNIDiscoveryResult{Version: 3, Sources: []string{opts.Source, opts.CheckSource}, ALPN: "h2", Verified: true, Candidates: 1, Domains: []string{"example.com"}, FetchedAt: time.Now()}
	if err := saveDiscoveryCache(opts, result); err != nil {
		t.Fatal(err)
	}
	if got, ok := loadDiscoveryCache(opts); !ok || !got.FromCache {
		t.Fatal("verified cache not loaded")
	}
	other := opts
	other.ALPN = "h3"
	if _, ok := loadDiscoveryCache(other); ok {
		t.Fatal("h2 cache reused for h3")
	}
	other = opts
	other.Source = "https://ranks.example.com/data.zip"
	if _, ok := loadDiscoveryCache(other); ok {
		t.Fatal("cache reused across sources")
	}
	result.Verified = false
	if err := saveDiscoveryCache(opts, result); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadDiscoveryCache(opts); ok {
		t.Fatal("unverified cache accepted")
	}
	result.Verified = true
	result.FetchedAt = time.Now().Add(-8 * 24 * time.Hour)
	if err := saveDiscoveryCache(opts, result); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadDiscoveryCache(opts); ok {
		t.Fatal("expired cache accepted")
	}
	info, err := os.Stat(discoveryCachePath(opts))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("cache permissions: %v %v", info, err)
	}
}

func TestSNIDiscoveryFailsClosed(t *testing.T) {
	opts := SNIDiscoveryOptions{CacheDir: t.TempDir(), Refresh: true}
	fetch := func(context.Context, string) (map[string]int, error) { return map[string]int{"example.com": 1}, nil }
	probe := func(context.Context, []string, string, int) []string { return nil }
	if result, err := discoverSNIPoolWith(context.Background(), opts, fetch, probe); err == nil || result != nil {
		t.Fatal("empty validation silently fell back to candidates")
	}
	probe = func(context.Context, []string, string, int) []string { return []string{"example.com"} }
	result, err := discoverSNIPoolWith(context.Background(), opts, fetch, probe)
	if err != nil || len(result.Domains) != 1 || !result.Verified {
		t.Fatalf("valid discovery: %v %v", result, err)
	}
	fetch = func(context.Context, string) (map[string]int, error) { return nil, errors.New("offline") }
	if _, err := discoverSNIPoolWith(context.Background(), opts, fetch, probe); err == nil {
		t.Fatal("forced refresh ignored source error")
	}
	opts.Refresh = false
	if result, err := discoverSNIPoolWith(context.Background(), opts, fetch, probe); err != nil || !result.FromCache {
		t.Fatalf("cache should work offline: %v %v", result, err)
	}
}

func TestSNIDiscoveryOptions(t *testing.T) {
	for _, opts := range []SNIDiscoveryOptions{
		{Source: "http://example.com/rank.zip"},
		{Source: "https://user:pass@example.com/rank.zip"},
		{ALPN: "custom"},
		{Limit: 257},
		{Source: DefaultSNISource, CheckSource: DefaultSNISource},
	} {
		if _, err := normalizeDiscoveryOptions(opts); err == nil {
			t.Errorf("accepted invalid options %+v", opts)
		}
	}
}

func TestSNIDiscoverySeedFallback(t *testing.T) {
	opts := SNIDiscoveryOptions{CacheDir: t.TempDir(), Refresh: true, Seed: []string{"seed.example.com"}}
	offline := func(context.Context, string) (map[string]int, error) { return nil, errors.New("offline") }
	var probed []string
	probe := func(_ context.Context, domains []string, _ string, _ int) []string {
		probed = domains
		return domains
	}
	result, err := discoverSNIPoolWith(context.Background(), opts, offline, probe)
	if err != nil {
		t.Fatalf("seed fallback failed: %v", err)
	}
	if len(result.Domains) != 1 || result.Domains[0] != "seed.example.com" {
		t.Fatalf("seed not used: %v", result.Domains)
	}
	if result.OnlineUsed || result.SeedUsed != 1 {
		t.Fatalf("source flags wrong: online=%v seed=%d", result.OnlineUsed, result.SeedUsed)
	}
	if len(probed) != 1 {
		t.Fatalf("seed was not validated: %v", probed)
	}
}

func TestSNIDiscoverySeedMergedWithOnline(t *testing.T) {
	opts := SNIDiscoveryOptions{CacheDir: t.TempDir(), Refresh: true, Seed: []string{"seed.example.com"}}
	online := func(context.Context, string) (map[string]int, error) {
		return map[string]int{"online.example.com": 1, "seed.example.com": 2}, nil
	}
	probe := func(_ context.Context, domains []string, _ string, _ int) []string { return domains }
	result, err := discoverSNIPoolWith(context.Background(), opts, online, probe)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Domains) != 2 || !result.OnlineUsed {
		t.Fatalf("merge failed: %v online=%v", result.Domains, result.OnlineUsed)
	}
}

func TestSNIDiscoverySkipOnline(t *testing.T) {
	opts := SNIDiscoveryOptions{CacheDir: t.TempDir(), Refresh: true, Seed: []string{"seed.example.com"}, SkipOnline: true}
	called := false
	fetch := func(context.Context, string) (map[string]int, error) {
		called = true
		return nil, errors.New("should not be called")
	}
	probe := func(_ context.Context, domains []string, _ string, _ int) []string { return domains }
	result, err := discoverSNIPoolWith(context.Background(), opts, fetch, probe)
	if err != nil || called || result.OnlineUsed {
		t.Fatalf("skip-online violated: err=%v called=%v online=%v", err, called, result.OnlineUsed)
	}
}
