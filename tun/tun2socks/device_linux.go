package tun2socks

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	iffTun   = 0x0001
	iffNoPI  = 0x1000
	tunSetIf = 0x400454ca
)

func OpenTUN(name string) (*os.File, error) {
	if len(name) >= 16 {
		return nil, fmt.Errorf("tun: name too long")
	}
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	var ifr [40]byte
	copy(ifr[:16], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTun | iffNoPI
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tunSetIf, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		f.Close()
		return nil, errno
	}
	return f, nil
}

func Setup(name, gateway string, mtu int) error {
	cmds := [][]string{
		{"ip", "addr", "add", gateway + "/32", "dev", name},
		{"ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu), "up"},
		{"ip", "route", "add", "0.0.0.0/1", "dev", name},
		{"ip", "route", "add", "128.0.0.0/1", "dev", name},
	}
	var firstErr error
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%v: %s", err, string(out))
		}
	}
	return firstErr
}

func Teardown(name string) error {
	cmds := [][]string{
		{"ip", "route", "del", "0.0.0.0/1", "dev", name},
		{"ip", "route", "del", "128.0.0.0/1", "dev", name},
		{"ip", "link", "set", "dev", name, "down"},
	}
	var firstErr error
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%v: %s", err, string(out))
		}
	}
	return firstErr
}
