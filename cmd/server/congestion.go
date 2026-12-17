package main

import (
	"log"
	"net"
	"syscall"
)

// tcpCongestion is the TCP_CONGESTION socket option number on Linux. Setting it
// requires the named controller to be registered in the kernel; if it is not,
// the call fails and the connection keeps the system default.
const tcpCongestion = 13

// setCongestion asks the kernel to use a specific congestion controller for one
// connection. The server uses this to opt the tunnel into the brutal controller
// without changing the machine-wide default, which other services rely on.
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
		// Not an error worth failing the connection over: a kernel without the
		// module simply keeps its default controller.
		log.Printf("cdt: tcp congestion %q unavailable: %v", name, serr)
	}
}
