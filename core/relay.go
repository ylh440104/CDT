package cdt

import (
	"io"
	"net"
	"strings"
	"time"
)

func Bridge(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	if bridgeHalfClose(a, b) {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	a.Close()
	b.Close()
	<-done
}

func Relay(s *Session) {
	for {
		st, err := s.AcceptStream()
		if err != nil {
			return
		}
		go relayOne(st)
	}
}

func relayOne(st *Stream) {
	defer st.Close()
	addr := string(st.Open())
	if addr == "" {
		return
	}
	if v, ok := strings.CutPrefix(addr, "d|"); ok {
		if key, target, ok2 := strings.Cut(v, "|"); ok2 {
			relayDown(st, key, target)
			return
		}
	}
	if v, ok := strings.CutPrefix(addr, "u|"); ok {
		relayUp(st, v)
		return
	}
	if v, ok := strings.CutPrefix(addr, "udp://"); ok {
		relayUDP(st, v)
		return
	}
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return
	}
	Bridge(st, c)
}

func BridgeLimited(a io.ReadWriteCloser, b io.ReadWriteCloser, max int64) {
	done := make(chan struct{}, 2)
	go func() {
		io.CopyN(a, b, max)
		done <- struct{}{}
	}()
	go func() {
		io.CopyN(b, a, max)
		done <- struct{}{}
	}()
	<-done
	a.Close()
	b.Close()
	<-done
}
