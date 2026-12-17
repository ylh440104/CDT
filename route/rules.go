// Package route decides whether a destination goes through the tunnel or
// connects directly. It is used by the transparent proxies so a deployment can
// run in rule mode (only matched traffic is proxied) or global mode (everything
// is proxied unless explicitly excluded).
package route

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Action is what to do with a connection.
type Action int

const (
	// Direct connects to the destination without the tunnel.
	Direct Action = iota
	// Proxy sends the connection through the tunnel.
	Proxy
)

func (a Action) String() string {
	if a == Direct {
		return "direct"
	}
	return "proxy"
}

// ParseAction accepts "direct" or "proxy" (case-insensitive).
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "direct":
		return Direct, nil
	case "proxy":
		return Proxy, nil
	}
	return Proxy, fmt.Errorf("route: unknown action %q (want direct or proxy)", s)
}

type rule struct {
	prefix netip.Prefix
	suffix string
	action Action
}

// Rules is an ordered set of destination rules with a default action.
type Rules struct {
	def   Action
	rules []rule
}

// Default returns the action used when nothing matches.
func (r *Rules) Default() Action {
	if r == nil {
		return Proxy
	}
	return r.def
}

// Len reports how many rules are loaded.
func (r *Rules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.rules)
}

// New builds an empty rule set with the given default action.
func New(def Action) *Rules { return &Rules{def: def} }

// AddPrefix registers a CIDR rule. Longer prefixes win over shorter ones.
func (r *Rules) AddPrefix(cidr string, a Action) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return fmt.Errorf("route: bad prefix %q: %w", cidr, err)
	}
	r.rules = append(r.rules, rule{prefix: p.Masked(), action: a})
	r.sort()
	return nil
}

// AddSuffix registers a domain-suffix rule. A leading dot is optional.
func (r *Rules) AddSuffix(domain string, a Action) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, ".")
	if d == "" || strings.ContainsAny(d, "/ \t") {
		return fmt.Errorf("route: bad domain %q", domain)
	}
	r.rules = append(r.rules, rule{suffix: d, action: a})
	r.sort()
	return nil
}

func (r *Rules) sort() {
	sort.SliceStable(r.rules, func(i, j int) bool {
		a, b := r.rules[i], r.rules[j]
		ab, bb := a.prefix.Bits(), b.prefix.Bits()
		if a.prefix.IsValid() != b.prefix.IsValid() {
			return a.prefix.IsValid()
		}
		if ab != bb {
			return ab > bb
		}
		return len(a.suffix) > len(b.suffix)
	})
}

// Load reads rules from path. Each non-empty, non-comment line is
// "<direct|proxy> <cidr-or-domain>".
func Load(path string) (*Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := New(Proxy)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) == 1 {
			a, err := ParseAction(fields[0])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			r.def = a
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("route: line %d: want '<action> <target>'", line)
		}
		a, err := ParseAction(fields[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		target := fields[1]
		if strings.Contains(target, "/") || isNumeric(target) {
			if err := r.AddPrefix(target, a); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			continue
		}
		if err := r.AddSuffix(target, a); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return r, nil
}

func isNumeric(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' && c != ':' {
			return false
		}
	}
	return s != ""
}

// DecideIP resolves the action for an address.
func (r *Rules) DecideIP(addr netip.Addr) Action {
	if r == nil {
		return Proxy
	}
	addr = addr.Unmap()
	for _, ru := range r.rules {
		if ru.prefix.IsValid() && ru.prefix.Contains(addr) {
			return ru.action
		}
	}
	return r.def
}

// DecideHost resolves the action for "host:port", an address or a domain.
func (r *Rules) DecideHost(hostport string) Action {
	if r == nil {
		return Proxy
	}
	host := hostport
	if h, _, err := splitHostPort(hostport); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return r.DecideIP(addr)
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, ru := range r.rules {
		if ru.suffix == "" {
			continue
		}
		if lower == ru.suffix || strings.HasSuffix(lower, "."+ru.suffix) {
			return ru.action
		}
	}
	return r.def
}

func splitHostPort(s string) (string, string, error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, "", fmt.Errorf("no port")
	}
	return strings.Trim(s[:i], "[]"), s[i+1:], nil
}
