package main

import (
	"crypto/tls"
	"log"
	"net"
	"time"

	"cdt/core"
)

// Keep the original internal caller signature with the dedicated defaults.
func serveOwnedTLS(ln net.Listener, cert tls.Certificate, sec *cdt.SecretSet, sh *cdt.Shaper, maxIP, maxActive, maxPending int, setupTimeout time.Duration) error {
	budget, err := cdt.NewOwnedRelayBudget(cdt.DefaultOwnedSessionRelays, cdt.DefaultOwnedListenerRelays)
	if err != nil {
		return err
	}
	return serveBoundedOwnedTLS(ln, cert, sec, sh, maxIP, maxActive, maxPending, setupTimeout, budget)
}

func serveBoundedOwnedTLS(ln net.Listener, cert tls.Certificate, sec *cdt.SecretSet, sh *cdt.Shaper, maxIP, maxActive, maxPending int, setupTimeout time.Duration, budget *cdt.OwnedRelayBudget) error {
	if budget == nil || setupTimeout <= 0 || maxIP < 1 || maxActive < 1 || maxPending < 1 || maxPending > maxActive {
		return errOwnedAdmission
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   cdt.TLSStreamALPNs(),
	}
	gate := newOwnedServerGate(maxIP, maxActive, maxPending, setupTimeout)
	defer gate.stop()
	log.Printf("cdt: owned TLS listening on %s", ln.Addr())
	for {
		raw, err := ln.Accept()
		if err != nil {
			return err
		}
		accepted := time.Now()
		lease, err := gate.admit(raw, remoteIP(raw), accepted)
		if err != nil {
			continue
		}
		go func(q *ownedServerLease) {
			defer q.release()
			s, err := cdt.NewOwnedServerSessionTLS(tls.Server(q.raw, cfg), sh, sec, q.deadline)
			if err != nil {
				return
			}
			q.authenticated()
			heartbeat := make(chan struct{})
			go func() { defer close(heartbeat); keepalive(s) }()
			defer func() {
				// A raw close makes teardown independent of a peer reading
				// TLS alerts. Active capacity stays charged until all children
				// stop; normal per-stream half close happens before this.
				q.raw.Close()
				s.Close()
				<-heartbeat
				s.WaitOwnedServer()
			}()
			budget.Relay(s)
		}(lease)
	}
}
