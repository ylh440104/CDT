package tun2socks

// Rule-based routing for the TUN dialer.
//
// The file format matches cdt/route: one "<direct|proxy> <cidr|domain>" per
// line, a lone "direct"/"proxy" line sets the default, and "#" starts a
// comment. It is duplicated here because the TUN helper is a separate Go
// module that must build without the main module's dependencies.

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Action decides how a destination is reached.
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

// ParseAction accepts "direct" or "proxy".
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "direct":
		return Direct, nil
	case "proxy":
		return Proxy, nil
	}
	return Proxy, fmt.Errorf("route: unknown action %q", s)
}

type rule struct {
	prefix netip.Prefix
	suffix string
	action Action
}

// Rules is an ordered rule set with a default action.
type Rules struct {
	def   Action
	rules []rule
}

// NewRules builds an empty set with the given default.
func NewRules(def Action) *Rules { return &Rules{def: def} }

// LoadRules parses a rules file.
func LoadRules(path string) (*Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := NewRules(Proxy)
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
		if strings.Contains(target, "/") || numeric(target) {
			p, perr := netip.ParsePrefix(target)
			if perr != nil {
				return nil, fmt.Errorf("line %d: %w", line, perr)
			}
			r.rules = append(r.rules, rule{prefix: p.Masked(), action: a})
		} else {
			d := strings.TrimPrefix(strings.ToLower(target), ".")
			if d == "" {
				return nil, fmt.Errorf("route: line %d: empty domain", line)
			}
			r.rules = append(r.rules, rule{suffix: d, action: a})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	r.sort()
	return r, nil
}

func numeric(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' && c != ':' {
			return false
		}
	}
	return s != ""
}

func (r *Rules) sort() {
	sort.SliceStable(r.rules, func(i, j int) bool {
		a, b := r.rules[i], r.rules[j]
		ai, bi := a.prefix.IsValid(), b.prefix.IsValid()
		if ai != bi {
			return ai
		}
		if ai && a.prefix.Bits() != b.prefix.Bits() {
			return a.prefix.Bits() > b.prefix.Bits()
		}
		return len(a.suffix) > len(b.suffix)
	})
}

// Decide reports how to reach "host:port".
func (r *Rules) Decide(hostport string) Action {
	if r == nil {
		return Proxy
	}
	host := hostport
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		host = strings.Trim(hostport[:i], "[]")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		for _, ru := range r.rules {
			if ru.prefix.IsValid() && ru.prefix.Contains(addr) {
				return ru.action
			}
		}
		return r.def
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

// Count reports how many rules are loaded.
func (r *Rules) Count() int {
	if r == nil {
		return 0
	}
	return len(r.rules)
}
