package redir

import (
	"io"
	"net"
	"testing"
	"time"
)

func fakeSocks(t *testing.T, target string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var greet [3]byte
				if _, err := io.ReadFull(c, greet[:]); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				var hdr [4]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				var skip int
				switch hdr[3] {
				case 1:
					skip = 4
				case 3:
					var l [1]byte
					io.ReadFull(c, l[:])
					skip = int(l[0])
				case 4:
					skip = 16
				}
				if _, err := io.ReadFull(c, make([]byte, skip+2)); err != nil {
					return
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(up, c); done <- struct{}{} }()
				go func() { io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSocksDialEcho(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	s := &Socks{Addr: fakeSocks(t, echo.Addr().String()), Timeout: 3 * time.Second}
	c, err := s.Dial(echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q", buf)
	}
}

func TestSocksDialRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 3))
		c.Write([]byte{5, 0xFF})
	}()
	s := &Socks{Addr: ln.Addr().String(), Timeout: 2 * time.Second}
	if _, err := s.Dial("127.0.0.1:1"); err == nil {
		t.Fatal("expected error")
	}
}

func TestCounter(t *testing.T) {
	c := &Counter{}
	for i := 1; i <= 3; i++ {
		if got := c.Add(); got != i {
			t.Fatalf("got %d want %d", got, i)
		}
	}
}
