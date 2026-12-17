package route

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultWhenNothingLoaded(t *testing.T) {
	var r *Rules
	if r.DecideHost("1.2.3.4:443") != Proxy {
		t.Fatal("nil rules must default to proxy")
	}
	if r.Len() != 0 || r.Default() != Proxy {
		t.Fatal("nil rules metadata")
	}
}

func TestGlobalMode(t *testing.T) {
	r := New(Proxy)
	if r.DecideHost("8.8.8.8:53") != Proxy {
		t.Fatal("global mode must proxy")
	}
	if err := r.AddPrefix("10.0.0.0/8", Direct); err != nil {
		t.Fatal(err)
	}
	if r.DecideHost("10.1.2.3:80") != Direct {
		t.Fatal("exclusion not honoured")
	}
	if r.DecideHost("1.1.1.1:443") != Proxy {
		t.Fatal("unmatched must stay proxied")
	}
}

func TestRuleMode(t *testing.T) {
	r := New(Direct)
	if err := r.AddPrefix("0.0.0.0/0", Proxy); err != nil {
		t.Fatal(err)
	}
	if r.DecideHost("8.8.8.8:53") != Proxy {
		t.Fatal("catch-all proxy rule ignored")
	}
}

func TestLongestPrefixWins(t *testing.T) {
	r := New(Proxy)
	for _, c := range []struct {
		cidr string
		act  Action
	}{
		{"0.0.0.0/0", Proxy},
		{"192.168.0.0/16", Direct},
		{"192.168.1.0/24", Proxy},
	} {
		if err := r.AddPrefix(c.cidr, c.act); err != nil {
			t.Fatal(err)
		}
	}
	if r.DecideHost("192.168.1.5:80") != Proxy {
		t.Fatal("/24 must beat /16")
	}
	if r.DecideHost("192.168.2.5:80") != Direct {
		t.Fatal("/16 must beat /0")
	}
}

func TestDomainRules(t *testing.T) {
	r := New(Proxy)
	if err := r.AddSuffix(".cn", Direct); err != nil {
		t.Fatal(err)
	}
	if err := r.AddSuffix("internal.example.com", Direct); err != nil {
		t.Fatal(err)
	}
	if r.DecideHost("www.people.cn:443") != Direct {
		t.Fatal(".cn suffix not matched")
	}
	if r.DecideHost("a.internal.example.com:443") != Direct {
		t.Fatal("subdomain not matched")
	}
	if r.DecideHost("notinternal.example.com:443") != Proxy {
		t.Fatal("suffix matched too loosely")
	}
	if r.DecideHost("example.com:443") != Proxy {
		t.Fatal("unexpected direct")
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.txt")
	body := `# comment
direct
direct 10.0.0.0/8
proxy 203.0.113.0/24
direct .corp.example
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.Default() != Direct {
		t.Fatal("default action line ignored")
	}
	if r.Len() != 3 {
		t.Fatalf("want 3 rules got %d", r.Len())
	}
	if r.DecideHost("10.9.9.9:22") != Direct {
		t.Fatal("direct cidr not applied")
	}
	if r.DecideHost("203.0.113.9:443") != Proxy {
		t.Fatal("proxy cidr not applied")
	}
	if r.DecideHost("git.corp.example:443") != Direct {
		t.Fatal("domain rule not applied")
	}
	if r.DecideHost("8.8.8.8:53") != Direct {
		t.Fatal("default action not applied")
	}
}

func TestLoadRejectsBadLines(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{
		"allow 1.2.3.0/24\n",
		"direct 300.1.1.1/24\n",
		"direct a b c\n",
	} {
		path := filepath.Join(dir, "bad.txt")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("accepted invalid rules: %q", body)
		}
	}
}

func TestDecideIPUnmapped(t *testing.T) {
	r := New(Proxy)
	if err := r.AddPrefix("1.1.1.0/24", Direct); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("::ffff:1.1.1.1")
	if r.DecideIP(addr) != Direct {
		t.Fatal("IPv4-mapped address not unmapped")
	}
}
