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

// Linux exposes SCTP through the ordinary socket API, so no cgo and no
// external library are needed: socket(AF_INET, SOCK_STREAM, 132).
//
// SCTP_REMOTE_UDP_ENCAPS_PORT is the only encapsulation option in the uapi. It
// takes struct sctp_udpencaps, which embeds a full sockaddr_storage, so the
// option is 144 bytes and an int-sized argument is rejected with EINVAL.
const (
	solSCTP         = 132
	sctpRemoteEncap = 132
)

// sctpBuffer is the socket buffer requested for SCTP associations. The kernel
// default is around 208 KB, which caps a long fat link well below its capacity;
// SCTP has no autotuning of its own.
const sctpBuffer = 8 << 20

// setSCTPBuffers raises both directions of one socket. Callers also need
// net.sctp.rcvbuf_policy and net.sctp.sndbuf_policy set to 1, otherwise the
// kernel clamps the request to net.core.rmem_max.
func setSCTPBuffers(fd int) {
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, sctpBuffer)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, sctpBuffer)
}

// sctpUDPEncaps mirrors struct sctp_udpencaps:
//
//	sctp_assoc_t          sue_assoc_id;
//	struct sockaddr_storage sue_address;
//	uint16_t               sue_port;
type sctpUDPEncaps struct {
	AssocID uint32
	_       uint32
	Addr    [128]byte
	Port    uint16
	_       [6]byte
}

// setSCTPEncapPort asks the kernel to move SCTP over UDP on the given port,
// which is what lets the protocol survive NAT and rules that only know TCP/UDP.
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

// ListenSCTP binds an SCTP association listener. When encapPort is non-zero the
// kernel is told to expect RFC 6951 UDP encapsulation on that UDP port, which is
// what makes the protocol usable behind NAT.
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

// DialSCTP opens one association to addr. The optional encapPort tells the
// kernel to send the SCTP packets inside UDP towards that port.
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

// sctpUnavailable reports whether the error means the platform simply has no
// usable SCTP stack, as opposed to a real failure worth surfacing. Android
// kernels omit the protocol and SELinux may deny creating the socket, so both
// cases end up here and the caller can fall back to another transport.
func sctpUnavailable(err error) bool {
	switch err {
	case syscall.EPROTONOSUPPORT, syscall.EAFNOSUPPORT, syscall.EACCES,
		syscall.EPERM, syscall.ENOPROTOOPT, syscall.ENOENT:
		return true
	}
	return false
}

// EnableSCTPUDPEncap switches the kernel side of RFC 6951 on. The receive
// direction is driven by net.sctp.udp_port, which is a per-namespace sysctl:
// the setsockopt option only covers an existing association, so a listener
// needs this file written instead. It returns the previous value so a caller
// can restore it.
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

// EnableSCTPLargeBuffers switches the two sysctls that make a per-socket SCTP
// buffer request authoritative. Without them the kernel clamps SO_RCVBUF and
// SO_SNDBUF to net.core.{r,w}mem_max (~208 KB by default), and SCTP has no
// autotuning to work around it.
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

// SCTPUDPEncapActive reports the kernel's current encapsulation port, or 0 when
// SCTP travels as raw protocol 132.
func SCTPUDPEncapActive() int {
	b, err := os.ReadFile("/proc/sys/net/sctp/udp_port")
	if err != nil {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return v
}
