//go:build linux

package cdt

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	solSCTP         = 132
	sctpRemoteEncap = 132
)

const sctpBuffer = 8 << 20

func setSCTPBuffers(fd int) {
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, sctpBuffer)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, sctpBuffer)
}

type sctpUDPEncaps struct {
	AssocID uint32
	_       uint32
	Addr    [128]byte
	Port    uint16
	_       [6]byte
}

func setSCTPEncapPort(fd, port int) error {
	enc := sctpUDPEncaps{Port: uint16(port)}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(solSCTP),
		uintptr(sctpRemoteEncap),
		uintptr(unsafe.Pointer(&enc)),
		unsafe.Sizeof(enc),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func ListenSCTP(addr string, encapPort int) (*SCTPListener, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("cdt: sctp listen: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("cdt: sctp listen: bad port %q", portStr)
	}
	var sa4 syscall.SockaddrInet4
	sa4.Port = port
	if host != "" && host != "0.0.0.0" {
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, fmt.Errorf("cdt: sctp listen: bad address %q", host)
		}
		v4 := ip.To4()
		if v4 == nil {
			return nil, fmt.Errorf("cdt: sctp listen: %q is not IPv4", host)
		}
		copy(sa4.Addr[:], v4)
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, ipprotoSCTP)
	if err != nil {
		if sctpUnavailable(err) {
			return nil, ErrSCTPUnsupported
		}
		return nil, fmt.Errorf("cdt: sctp socket: %w", err)
	}
	if encapPort > 0 {
		if err := setSCTPEncapPort(fd, encapPort); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp set udp encapsulation: %w", err)
		}
	}
	setSCTPBuffers(fd)
	if err := syscall.Bind(fd, &sa4); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("cdt: sctp bind %s: %w", addr, err)
	}
	if err := syscall.Listen(fd, 128); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("cdt: sctp listen %s: %w", addr, err)
	}
	f := os.NewFile(uintptr(fd), "cdt-sctp-listen")
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("cdt: sctp wrap listener: %w", err)
	}
	return &SCTPListener{l: l}, nil
}

func DialSCTP(addr string, timeout time.Duration, encapPort int) (Conn, error) {
	if timeout <= 0 {
		timeout = sctpDialTimeout
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("cdt: sctp dial: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("cdt: sctp dial: bad port %q", portStr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ips, lerr := net.LookupIP(host)
		if lerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("cdt: sctp dial: cannot resolve %q", host)
		}
		for _, cand := range ips {
			if v4 := cand.To4(); v4 != nil {
				ip = cand
				break
			}
		}
		if ip == nil {
			return nil, fmt.Errorf("cdt: sctp dial: %q has no IPv4 address", host)
		}
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, fmt.Errorf("cdt: sctp dial: %q is not IPv4", host)
	}
	var sa4 syscall.SockaddrInet4
	sa4.Port = port
	copy(sa4.Addr[:], v4)

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, ipprotoSCTP)
	if err != nil {
		if sctpUnavailable(err) {
			return nil, ErrSCTPUnsupported
		}
		return nil, fmt.Errorf("cdt: sctp socket: %w", err)
	}
	if encapPort > 0 {
		if err := setSCTPEncapPort(fd, encapPort); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp set udp encapsulation: %w", err)
		}
	}
	setSCTPBuffers(fd)
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("cdt: sctp nonblock: %w", err)
	}
	err = syscall.Connect(fd, &sa4)
	if err != nil && err != syscall.EINPROGRESS && err != syscall.EALREADY {
		syscall.Close(fd)
		return nil, fmt.Errorf("cdt: sctp connect %s: %w", addr, err)
	}
	if err == syscall.EINPROGRESS || err == syscall.EALREADY {
		var wfds syscall.FdSet
		idx := int(fd) / 64
		bit := uint(int(fd) % 64)
		if idx >= len(wfds.Bits) {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp dial: fd %d out of select range", fd)
		}
		wfds.Bits[idx] |= 1 << bit
		tv := syscall.NsecToTimeval(timeout.Nanoseconds())
		n, serr := syscall.Select(fd+1, nil, &wfds, nil, &tv)
		if serr != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp select: %w", serr)
		}
		if n == 0 {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp connect %s: timeout after %s", addr, timeout)
		}
		soErr, gerr := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
		if gerr != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp so_error: %w", gerr)
		}
		if soErr != 0 {
			syscall.Close(fd)
			return nil, fmt.Errorf("cdt: sctp connect %s: %w", addr, syscall.Errno(soErr))
		}
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("cdt: sctp blocking: %w", err)
	}
	f := os.NewFile(uintptr(fd), "cdt-sctp-conn")
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("cdt: sctp wrap conn: %w", err)
	}
	return sctpConn{c}, nil
}

func sctpUnavailable(err error) bool {
	switch err {
	case syscall.EPROTONOSUPPORT, syscall.EAFNOSUPPORT, syscall.EACCES,
		syscall.EPERM, syscall.ENOPROTOOPT, syscall.ENOENT:
		return true
	}
	return false
}

func EnableSCTPUDPEncap(port int) (int, error) {
	const path = "/proc/sys/net/sctp/udp_port"
	oldRaw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("cdt: read %s: %w", path, err)
	}
	old, _ := strconv.Atoi(strings.TrimSpace(string(oldRaw)))
	if err := os.WriteFile(path, []byte(strconv.Itoa(port)), 0o644); err != nil {
		return old, fmt.Errorf("cdt: write %s: %w", path, err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return old, nil
	}
	if v, _ := strconv.Atoi(strings.TrimSpace(string(got))); v != port {
		return old, fmt.Errorf("cdt: %s stayed at %d after writing %d", path, v, port)
	}
	return old, nil
}

func EnableSCTPLargeBuffers() error {
	for _, name := range []string{"rcvbuf_policy", "sndbuf_policy"} {
		path := "/proc/sys/net/sctp/" + name
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
			return fmt.Errorf("cdt: write %s: %w", path, err)
		}
	}
	return nil
}

func SCTPUDPEncapActive() int {
	b, err := os.ReadFile("/proc/sys/net/sctp/udp_port")
	if err != nil {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return v
}
