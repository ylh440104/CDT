package tun2socks

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRulesDecide(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.txt")
	body := `proxy
direct 10.0.0.0/8
direct .cn
direct internal.example.com
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := LoadRules(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.Count() != 3 {
		t.Fatalf("want 3 rules, got %d", r.Count())
	}
	for host, want := range map[string]Action{
		"10.1.1.1:80":                  Direct,
		"www.people.cn:443":            Direct,
		"api.internal.example.com:443": Direct,
		"8.8.8.8:53":                   Proxy,
		"example.com:443":              Proxy,
	} {
		if got := r.Decide(host); got != want {
			t.Errorf("%s -> %v want %v", host, got, want)
		}
	}
}

func TestRulesNilIsProxy(t *testing.T) {
	var r *Rules
	if r.Decide("1.2.3.4:443") != Proxy || r.Count() != 0 {
		t.Fatal("nil rules must proxy")
	}
}

func TestRulesRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{"allow 1.1.1.0/24\n", "direct 999.1.1.1/24\n"} {
		path := filepath.Join(dir, "bad.txt")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRules(path); err == nil {
			t.Fatalf("accepted %q", body)
		}
	}
}
