//go:build !linux

package cdt

import "time"

// ListenSCTP is unavailable where the platform has no kernel SCTP stack.
func ListenSCTP(addr string, encapPort int) (*SCTPListener, error) {
	return nil, ErrSCTPUnsupported
}

// DialSCTP is unavailable where the platform has no kernel SCTP stack.
func DialSCTP(addr string, timeout time.Duration, encapPort int) (Conn, error) {
	return nil, ErrSCTPUnsupported
}

// EnableSCTPUDPEncap is unavailable without a kernel SCTP stack.
func EnableSCTPUDPEncap(port int) (int, error) { return 0, ErrSCTPUnsupported }

// EnableSCTPLargeBuffers is unavailable without a kernel SCTP stack.
func EnableSCTPLargeBuffers() error { return ErrSCTPUnsupported }

// SCTPUDPEncapActive reports 0 where SCTP does not exist.
func SCTPUDPEncapActive() int { return 0 }
