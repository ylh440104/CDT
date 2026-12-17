//go:build !linux

package cdt

import "time"

func ListenSCTP(addr string, encapPort int) (*SCTPListener, error) {
	return nil, ErrSCTPUnsupported
}

func DialSCTP(addr string, timeout time.Duration, encapPort int) (Conn, error) {
	return nil, ErrSCTPUnsupported
}

func EnableSCTPUDPEncap(port int) (int, error) { return 0, ErrSCTPUnsupported }

func EnableSCTPLargeBuffers() error { return ErrSCTPUnsupported }

func SCTPUDPEncapActive() int { return 0 }
