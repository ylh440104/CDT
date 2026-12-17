package main

import (
	"errors"
	"time"
)

// Only an explicitly selected owned TLS client uses this SOCKS setup budget.
// It bounds pending local negotiations, not admitted, authenticated streams.
const (
	ownedSOCKSSetupMax   = 64
	ownedSOCKSSetupLimit = 10 * time.Second
)

var (
	errSOCKSSetupCapacity  = errors.New("cdt: owned TLS SOCKS setup capacity reached")
	errSOCKSCredentialPair = errors.New("cdt: owned TLS SOCKS username and password must both be omitted or both contain 1 to 255 bytes")
)

func validateOwnedSOCKSCredentials(user, pass string) error {
	if user == "" && pass == "" {
		return nil
	}
	if user == "" || pass == "" || len(user) > 255 || len(pass) > 255 {
		return errSOCKSCredentialPair
	}
	return nil
}

type ownedSOCKSDeadline interface {
	SetDeadline(time.Time) error
}

type ownedSOCKSAdmission struct {
	pending chan struct{}
	limit   time.Duration
}

type ownedSOCKSLease struct {
	gate     *ownedSOCKSAdmission
	conn     ownedSOCKSDeadline
	returned bool // one handler owns its lease
}

func newOwnedSOCKSAdmission(n int, timeout time.Duration) *ownedSOCKSAdmission {
	return &ownedSOCKSAdmission{pending: make(chan struct{}, n), limit: timeout}
}

func (a *ownedSOCKSAdmission) acquire(c ownedSOCKSDeadline, acceptedAt time.Time) (*ownedSOCKSLease, error) {
	select {
	case a.pending <- struct{}{}:
	default:
		return nil, errSOCKSSetupCapacity
	}
	x := &ownedSOCKSLease{gate: a, conn: c}
	if err := c.SetDeadline(acceptedAt.Add(a.limit)); err != nil {
		x.release()
		return nil, err
	}
	return x, nil
}

func (x *ownedSOCKSLease) release() {
	if !x.returned {
		x.returned = true
		<-x.gate.pending
	}
}

// ready clears setup I/O limits before releasing ownership. A failed clear
// still relinquishes the slot but must not admit the application stream.
func (x *ownedSOCKSLease) ready() error {
	err := x.conn.SetDeadline(time.Time{})
	x.release()
	return err
}
