package cdt

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ReverseHostLookup is a reverse-IP provider: it returns hostnames that were
// observed on the given address. Deployments can point this at their own
// provider; the default is a free endpoint and may be rate limited.
var ReverseHostLookup = "https://api.hackertarget.com/reverseiplookup/?q="

const localSNIMaxCandidates = 40

// DiscoverLocalSNI finds hostnames that actually resolve to this server, so the
// SNI in a handshake matches the address it is sent to. That is the only way a
// borrowed-looking name stops being a mismatch; everything it returns has been
// verified against the live server.
func DiscoverLocalSNI(ctx context.Context, ip, alpn string, conc int) []string {
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil {
		return nil
	}
	cands := map[string]bool{}
	if names, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil {
		for _, n := range names {
			if d := normalizeSNI(strings.TrimSuffix(n, ".")); d != "" {
				cands[d] = true
			}
		}
	}
	for _, d := range lookupReverseHosts(ctx, ip) {
		if n := normalizeSNI(d); n != "" {
			cands[n] = true
		}
	}
	if len(cands) == 0 {
		return nil
	}
	list := make([]string, 0, len(cands))
	for d := range cands {
		list = append(list, d)
	}
	sort.Strings(list)
	if len(list) > localSNIMaxCandidates {
		list = list[:localSNIMaxCandidates]
	}
	verified := probeSNIWith(ctx, list, alpn, conc, func(c context.Context, domain, protocol string) bool {
		return resolvesTo(c, domain, addr) && probeSNIDomain(c, domain, protocol)
	})
	return verified
}

func lookupReverseHosts(ctx context.Context, ip string) []string {
	if ReverseHostLookup == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ReverseHostLookup+ip, nil)
	if err != nil {
		return nil
	}
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.Contains(strings.ToLower(line), "no records") || strings.Contains(line, "error") {
			continue
		}
		out = append(out, line)
		if len(out) >= localSNIMaxCandidates {
			break
		}
	}
	return out
}

func resolvesTo(ctx context.Context, domain string, want net.IP) bool {
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip", domain)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.Equal(want) {
			return true
		}
	}
	return false
}

// LocalSNIPriority puts host-matched names first, then alternates the local
// seed with the online list so neither side starves the other.
func LocalSNIPriority(local, seed, online []string, limit int) []string {
	ordered := MergeSNI(append(append([]string{}, local...), interleaveSNI(seed, online)...))
	if limit > 0 && len(ordered) > limit {
		ordered = ordered[:limit]
	}
	return ordered
}

var errNoLocalSNI = errors.New("no hostname resolves to this server")
