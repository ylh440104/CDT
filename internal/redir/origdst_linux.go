package redir

import (
	"net"
	"strconv"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

func OriginalDst(c *net.TCPConn) (string, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	var out string
	var serr error
	cerr := raw.Control(func(fd uintptr) {
		var sa syscall.RawSockaddrInet4
		l := uint32(unsafe.Sizeof(sa))
		_, _, e := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.SOL_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&sa)),
			uintptr(unsafe.Pointer(&l)),
			0,
		)
		if e != 0 {
			serr = e
			return
		}
		if sa.Family != syscall.AF_INET {
			serr = syscall.EAFNOSUPPORT
			return
		}
		ip := net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3])
		p := uint16(sa.Port)
		port := int(p>>8 | p<<8)
		out = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	})
	if cerr != nil {
		return "", cerr
	}
	if serr != nil {
		return "", serr
	}
	return out, nil
}
