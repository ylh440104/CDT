package cdt

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	DefaultSNISource      = "https://tranco-list.eu/top-1m.csv.zip"
	DefaultSNICheckSource = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
	sniCacheTTL           = 7 * 24 * time.Hour
	sniArchiveLimit       = 16 << 20
	sniExpandedLimit      = 64 << 20
	sniRankRows           = 200000
)

type SNIDiscoveryOptions struct {
	Source      string
	CheckSource string
	ALPN        string
	Limit       int
	Concurrency int
	ProbeBudget time.Duration
	CacheDir    string
	Refresh     bool
	Seed        []string
	SkipOnline  bool
	HostIP      string
}

type SNIDiscoveryResult struct {
	Version    int       `json:"version"`
	Sources    []string  `json:"sources"`
	ALPN       string    `json:"alpn"`
	Verified   bool      `json:"verified"`
	Candidates int       `json:"candidates"`
	Domains    []string  `json:"domains"`
	FetchedAt  time.Time `json:"fetched_at"`
	FromCache  bool      `json:"from_cache"`
	SeedUsed   int       `json:"seed_used"`
	OnlineUsed bool      `json:"online_used"`
	LocalUsed  int       `json:"local_used"`
}

func normalizeDiscoveryOptions(opts SNIDiscoveryOptions) (SNIDiscoveryOptions, error) {
	if opts.Source == "" {
		opts.Source = DefaultSNISource
	}
	if opts.CheckSource == "" {
		opts.CheckSource = DefaultSNICheckSource
	}
	for _, source := range []string{opts.Source, opts.CheckSource} {
		u, err := url.Parse(source)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return opts, errors.New("SNI rank source must be an HTTPS URL without credentials")
		}
	}
	if opts.Source == opts.CheckSource {
		return opts, errors.New("SNI rank sources must differ")
	}
	if opts.ALPN != "" && opts.ALPN != "h2" && opts.ALPN != "http/1.1" && opts.ALPN != "h3" {
		return opts, errors.New("unsupported SNI probe ALPN")
	}
	if opts.Limit <= 0 {
		opts.Limit = 60
	}
	if opts.Limit > 256 {
		return opts, errors.New("SNI candidate limit exceeds 256")
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.ProbeBudget <= 0 {
		opts.ProbeBudget = 20 * time.Second
	}
	opts.Seed = MergeSNI(opts.Seed)
	if opts.CacheDir == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return opts, err
		}
		opts.CacheDir = filepath.Join(dir, "cdt")
	}
	return opts, nil
}

func parseSNIRanks(r io.Reader, maxRows int) (map[string]int, error) {
	out := make(map[string]int)
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = 2
	for n := 0; n < maxRows; n++ {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		rank, err := strconv.Atoi(strings.TrimSpace(row[0]))
		host := normalizeSNI(row[1])
		if err != nil || rank <= 0 || host == "" {
			continue
		}
		if old, ok := out[host]; !ok || rank < old {
			out[host] = rank
		}
	}
	if len(out) == 0 {
		return nil, errors.New("rank source has no valid hostnames")
	}
	return out, nil
}

func fetchSNIRanks(ctx context.Context, source string) (map[string]int, error) {
	client := &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("invalid rank source redirect")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rank source returned %s", resp.Status)
	}
	if resp.ContentLength > sniArchiveLimit {
		return nil, errors.New("rank archive exceeds download limit")
	}
	tmp, err := os.CreateTemp("", "cdt-rank-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	n, copyErr := io.Copy(tmp, io.LimitReader(resp.Body, sniArchiveLimit+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if n > sniArchiveLimit {
		return nil, errors.New("rank archive exceeds download limit")
	}
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, file := range zr.File {
		if file.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(file.Name), ".csv") {
			continue
		}
		if file.UncompressedSize64 > sniExpandedLimit {
			return nil, errors.New("rank CSV exceeds decompressed size limit")
		}
		r, err := file.Open()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return parseSNIRanks(io.LimitReader(r, sniExpandedLimit), sniRankRows)
	}
	return nil, errors.New("rank archive contains no CSV")
}

// interleaveSNI alternates two candidate lists so neither source can starve
// the other when the overall limit is smaller than both lists combined.
func excludeSNI(all, drop []string) []string {
	if len(drop) == 0 {
		return all
	}
	skip := make(map[string]bool, len(drop))
	for _, d := range drop {
		skip[d] = true
	}
	out := make([]string, 0, len(all))
	for _, d := range all {
		if !skip[d] {
			out = append(out, d)
		}
	}
	return out
}

func interleaveSNI(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for i := 0; i < len(a) || i < len(b); i++ {
		if i < len(a) && !seen[a[i]] {
			seen[a[i]] = true
			out = append(out, a[i])
		}
		if i < len(b) && !seen[b[i]] {
			seen[b[i]] = true
			out = append(out, b[i])
		}
	}
	return out
}

func intersectSNIRanks(primary, secondary map[string]int, limit int) []string {
	var hosts []string
	for host := range primary {
		if _, ok := secondary[host]; ok && normalizeSNI(host) == host {
			hosts = append(hosts, host)
		}
	}
	sort.Slice(hosts, func(i, j int) bool {
		if primary[hosts[i]] == primary[hosts[j]] {
			return hosts[i] < hosts[j]
		}
		return primary[hosts[i]] < primary[hosts[j]]
	})
	seen := make(map[string]bool)
	var out []string
	for _, host := range hosts {
		base, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil || seen[base] {
			continue
		}
		seen[base] = true
		out = append(out, host)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func discoveryCachePath(opts SNIDiscoveryOptions) string {
	key := fmt.Sprintf("v3\n%s\n%s\n%s\n%d\n%s", opts.Source, opts.CheckSource, opts.ALPN, opts.Limit, strings.Join(opts.Seed, ","))
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(opts.CacheDir, "sni-v2-"+hex.EncodeToString(sum[:12])+".json")
}

func loadDiscoveryCache(opts SNIDiscoveryOptions) (*SNIDiscoveryResult, bool) {
	b, err := os.ReadFile(discoveryCachePath(opts))
	if err != nil || len(b) > 1<<20 {
		return nil, false
	}
	var result SNIDiscoveryResult
	if json.Unmarshal(b, &result) != nil || result.Version != 3 || !result.Verified || result.ALPN != opts.ALPN {
		return nil, false
	}
	if len(result.Sources) != 2 || result.Sources[0] != opts.Source || result.Sources[1] != opts.CheckSource {
		return nil, false
	}
	age := time.Since(result.FetchedAt)
	if age < -5*time.Minute || age >= sniCacheTTL || len(result.Domains) == 0 || len(result.Domains) > opts.Limit {
		return nil, false
	}
	domains := MergeSNI(result.Domains)
	if len(domains) != len(result.Domains) {
		return nil, false
	}
	for i := range domains {
		if domains[i] != result.Domains[i] {
			return nil, false
		}
	}
	result.FromCache = true
	return &result, true
}

func saveDiscoveryCache(opts SNIDiscoveryOptions, result *SNIDiscoveryResult) error {
	if err := os.MkdirAll(opts.CacheDir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(opts.CacheDir, ".sni-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(b)
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), discoveryCachePath(opts))
}

func DiscoverSNIPool(ctx context.Context, opts SNIDiscoveryOptions) (*SNIDiscoveryResult, error) {
	return discoverSNIPoolWith(ctx, opts, fetchSNIRanks, ProbeSNIContext)
}

func discoverSNIPoolWith(ctx context.Context, opts SNIDiscoveryOptions, fetch func(context.Context, string) (map[string]int, error), probe func(context.Context, []string, string, int) []string) (*SNIDiscoveryResult, error) {
	opts, err := normalizeDiscoveryOptions(opts)
	if err != nil {
		return nil, err
	}
	if !opts.Refresh {
		if result, ok := loadDiscoveryCache(opts); ok {
			return result, nil
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sources := []string{opts.Source, opts.CheckSource}
	var online []string
	if !opts.SkipOnline {
		type ranksResult struct {
			index int
			ranks map[string]int
			err   error
		}
		results := make(chan ranksResult, 2)
		for index, source := range sources {
			go func(index int, source string) {
				ranks, err := fetch(ctx, source)
				results <- ranksResult{index: index, ranks: ranks, err: err}
			}(index, source)
		}
		var ranks [2]map[string]int
		var onlineErr error
		for i := 0; i < 2; i++ {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case result := <-results:
				if result.err != nil {
					if onlineErr == nil {
						onlineErr = fmt.Errorf("SNI source %d: %w", result.index+1, result.err)
					}
					continue
				}
				ranks[result.index] = result.ranks
			}
		}
		if onlineErr != nil && len(opts.Seed) == 0 {
			return nil, onlineErr
		}
		if ranks[0] != nil && ranks[1] != nil {
			online = intersectSNIRanks(ranks[0], ranks[1], opts.Limit)
		}
	}
	var local []string
	if opts.HostIP != "" {
		budget := 25 * time.Second
		if opts.ProbeBudget > 0 && opts.ProbeBudget < budget {
			budget = opts.ProbeBudget
		}
		localCtx, localCancel := context.WithTimeout(ctx, budget)
		local = DiscoverLocalSNI(localCtx, opts.HostIP, opts.ALPN, opts.Concurrency)
		localCancel()
	}
	candidates := LocalSNIPriority(local, MergeSNI(opts.Seed), online, opts.Limit)
	if len(candidates) == 0 {
		return nil, errors.New("no SNI candidates from local, seed or online sources")
	}
	// local entries are already verified against this host; do not re-probe them
	verifiedLocal := MergeSNI(local)
	candidates = excludeSNI(candidates, verifiedLocal)
	budget := opts.ProbeBudget
	if budget <= 0 {
		budget = time.Duration(len(candidates)) * 1500 * time.Millisecond
		if budget < 20*time.Second {
			budget = 20 * time.Second
		}
		if budget > 180*time.Second {
			budget = 180 * time.Second
		}
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, budget)
	domains := probe(probeCtx, candidates, opts.ALPN, opts.Concurrency)
	probeCancel()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	domains = MergeSNI(verifiedLocal, domains)
	if len(domains) == 0 {
		return nil, errors.New("no SNI candidates passed certificate and protocol validation")
	}
	result := &SNIDiscoveryResult{
		Version:    3,
		Sources:    sources,
		ALPN:       opts.ALPN,
		Verified:   true,
		Candidates: len(candidates),
		Domains:    domains,
		FetchedAt:  time.Now().In(time.FixedZone("Asia/Shanghai", 8*3600)),
		SeedUsed:   len(opts.Seed),
		OnlineUsed: len(online) > 0,
		LocalUsed:  len(verifiedLocal),
	}
	if err := saveDiscoveryCache(opts, result); err != nil {
		return nil, fmt.Errorf("save SNI cache: %w", err)
	}
	return result, nil
}
