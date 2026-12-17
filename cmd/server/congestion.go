package main

import (
	"log"
	"net"
	"syscall"
)

const tcpCongestion = 13

func setCongestion(c *net.TCPConn, name string) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	var serr error
	if cerr := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, tcpCongestion, name)
	}); cerr != nil {
		return
	}
	if serr != nil {

		log.Printf("cdt: tcp congestion %q unavailable: %v", name, serr)
	}
}
