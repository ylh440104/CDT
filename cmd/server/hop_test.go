package main

import "testing"

func TestParseHopRange(t *testing.T) {
	for _, c := range []struct {
		in     string
		lo, hi int
		ok     bool
	}{
		{"20000-20010", 20000, 20010, true},
		{"443-443", 443, 443, true},
		{"20010-20000", 0, 0, false},
		{"0-100", 0, 0, false},
		{"100-70000", 0, 0, false},
		{"nosep", 0, 0, false},
		{"-100", 0, 0, false},
	} {
		lo, hi, ok := parseHopRange(c.in)
		if lo != c.lo || hi != c.hi || ok != c.ok {
			t.Errorf("%q -> %d,%d,%v", c.in, lo, hi, ok)
		}
	}
}
