package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func readAll(t *testing.T, c net.Conn, want int) []byte {
	t.Helper()
	buf := make([]byte, want)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %d bytes: %v", want, err)
	}
	return buf
}

func TestSNISplitConnFragmentsInOrder(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	payload := bytes.Repeat([]byte("x"), 500)
	sc := &sniSplitConn{Conn: a, splitAt: 120}
	go func() { sc.Write(payload) }()
	got := readAll(t, b, len(payload))
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload changed: %d bytes", len(got))
	}
}

func TestSNISplitConnSkipsSmallWrites(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	payload := bytes.Repeat([]byte("y"), 100)
	sc := &sniSplitConn{Conn: a, splitAt: 120}
	go func() { sc.Write(payload) }()
	if got := readAll(t, b, len(payload)); !bytes.Equal(got, payload) {
		t.Fatal("small write altered")
	}
}

func TestSNISplitConnSplitsOnlyOnce(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	sc := &sniSplitConn{Conn: a, splitAt: 60}
	first := bytes.Repeat([]byte("a"), 200)
	second := bytes.Repeat([]byte("b"), 200)
	go func() {
		sc.Write(first)
		sc.Write(second)
	}()
	got := readAll(t, b, len(first)+len(second))
	want := append(append([]byte{}, first...), second...)
	if !bytes.Equal(got, want) {
		t.Fatal("second write was fragmented or reordered")
	}
}

func TestSNISplitConnDisorderKeepsBytes(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	payload := []byte("0123456789abcdefghij")
	sc := &sniSplitConn{Conn: a, splitAt: 10, disorder: true}
	done := make(chan struct{})
	go func() {
		sc.Write(payload)
		close(done)
	}()
	b.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 64)
	for len(got) < len(payload) {
		n, err := b.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		got = append(got, buf[:n]...)
	}
	<-done
	// disorder sends the tail first; bytes must be preserved, order is expected
	// to differ, which TCP would repair through sequencing.
	if len(got) != len(payload) {
		t.Fatalf("lost bytes: %d", len(got))
	}
	if string(got[:len(payload)-10]) != string(payload[10:]) {
		t.Fatalf("tail not sent first: %q", got)
	}
}

func TestParsePortRange(t *testing.T) {
	for _, c := range []struct {
		in     string
		lo, hi int
		ok     bool
	}{
		{"20000-30000", 20000, 30000, true},
		{"443-443", 443, 443, true},
		{"30000-20000", 0, 0, false},
		{"0-100", 0, 0, false},
		{"100-70000", 0, 0, false},
		{"abc", 0, 0, false},
	} {
		lo, hi, ok := parsePortRange(c.in)
		if lo != c.lo || hi != c.hi || ok != c.ok {
			t.Errorf("%q -> %d,%d,%v", c.in, lo, hi, ok)
		}
	}
}
