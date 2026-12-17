package route

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
)

type Action int

const (
	Direct Action = iota

	Proxy
)

func (a Action) String() string {
	if a == Direct {
		return "direct"
	}
	return "proxy"
}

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

type Rules struct {
	def   Action
	rules []rule
}

func (r *Rules) Default() Action {
	if r == nil {
		return Proxy
	}
	return r.def
}

func (r *Rules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.rules)
}

func New(def Action) *Rules { return &Rules{def: def} }

func (r *Rules) AddPrefix(cidr string, a Action) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return fmt.Errorf("route: bad prefix %q: %w", cidr, err)
	}
	r.rules = append(r.rules, rule{prefix: p.Masked(), action: a})
	r.sort()
	return nil
}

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
