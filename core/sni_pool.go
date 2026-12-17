package cdt

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/publicsuffix"
)

func normalizeSNI(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if len(host) > 253 || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		return ""
	}
	return host
}

func SNIIndex(secret, alpn string, size int) int {
	if size <= 0 {
		return 0
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("cdt-sni-v2|" + alpn))
	return int(binary.BigEndian.Uint64(m.Sum(nil)[:8]) % uint64(size))
}

func PickSNI(secret, alpn string, pool []string) string {
	if len(pool) == 0 {
		return ""
	}
	return pool[SNIIndex(secret, alpn, len(pool))]
}

func RandomSNI(pool []string) (string, error) {
	if len(pool) == 0 {
		return "", errors.New("empty SNI pool")
	}
	index, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
	if err != nil {
		return "", err
	}
	return pool[index.Int64()], nil
}

func MergeSNI(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, group := range groups {
		for _, domain := range group {
			domain = normalizeSNI(domain)
			if domain != "" && !seen[domain] {
				seen[domain] = true
				out = append(out, domain)
			}
		}
	}
	return out
}

func ProbeSNI(domains []string, alpn string, budget time.Duration, concurrency int) []string {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	return ProbeSNIContext(ctx, domains, alpn, concurrency)
}

func ProbeSNIContext(ctx context.Context, domains []string, alpn string, concurrency int) []string {
	return probeSNIWith(ctx, domains, alpn, concurrency, probeSNIDomain)
}

func probeSNIWith(ctx context.Context, domains []string, alpn string, concurrency int, check func(context.Context, string, string) bool) []string {
	domains = MergeSNI(domains)
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > 8 {
		concurrency = 8
	}
	jobs := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var alive []string
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				if ctx.Err() != nil {
					return
				}
				attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
				ok := check(attempt, domain, alpn)
				cancel()
				if ok {
					mu.Lock()
					alive = append(alive, domain)
					mu.Unlock()
				}
			}
		}()
	}
feed:
	for _, domain := range domains {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- domain:
		}
	}
	close(jobs)
	wg.Wait()
	sort.Strings(alive)
	return alive
}

func publicSNIAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		if netip.MustParsePrefix(cidr).Contains(addr) {
			return false
		}
	}
	return true
}

func sniAddresses(ctx context.Context, domain string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses")
	}
	for _, addr := range addrs {
		if !publicSNIAddress(addr) {
			return nil, errors.New("non-public address in DNS response")
		}
	}
	sort.SliceStable(addrs, func(i, j int) bool { return addrs[i].Is4() && !addrs[j].Is4() })
	return addrs, nil
}

func probeSNIDomain(ctx context.Context, domain, alpn string) bool {
	if alpn != "" && alpn != "h2" && alpn != "http/1.1" && alpn != "h3" {
		return false
	}
	addrs, err := sniAddresses(ctx, domain)
	if err != nil {
		return false
	}
	cfg := &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12}
	if alpn != "" {
		cfg.NextProtos = []string{alpn}
	}
	for i, addr := range addrs {
		if i >= 2 || ctx.Err() != nil {
			break
		}
		target := net.JoinHostPort(addr.String(), "443")
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		if alpn == "h3" {
			cfg.MinVersion = tls.VersionTLS13
			conn, err := quic.DialAddr(attempt, target, cfg, &quic.Config{HandshakeIdleTimeout: 2 * time.Second})
			ok := err == nil
			if ok {
				ok = conn.ConnectionState().TLS.NegotiatedProtocol == "h3"
				conn.CloseWithError(0, "")
			}
			cancel()
			if ok {
				return true
			}
			continue
		}
		dialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
		conn, err := dialer.DialContext(attempt, "tcp", target)
		ok := err == nil
		if ok {
			state := conn.(*tls.Conn).ConnectionState()
			ok = alpn == "" || state.NegotiatedProtocol == alpn
			conn.Close()
		}
		cancel()
		if ok {
			return true
		}
	}
	return false
}
