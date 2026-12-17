package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"time"

	"cdt/core"
)

func ownedTLSFingerprint(raw string) ([]byte, error) {
	pin, err := hex.DecodeString(normalizePin(raw))
	if err != nil || len(pin) != sha256.Size {
		return nil, errors.New("cdt: -transport tls requires a SHA-256 certificate -pin")
	}
	return pin, nil
}

func (t *tunnel) dialOwnedTLS(server string) (*cdt.Session, error) {
	cfg := t.cfg
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return nil, err
	}
	name := cfg.sni
	if name == "" {
		name = host
	}
	tc, err := ownedTLSConfig(name, cfg.pin)
	if err != nil {
		return nil, err
	}
	netw := "tcp"
	if cfg.family == "4" || cfg.family == "6" {
		netw += cfg.family
	}
	to := cfg.dialTO
	if to <= 0 {
		to = 5 * time.Second
	}
	raw, err := (&net.Dialer{Timeout: to}).Dial(netw, server)
	if err != nil {
		return nil, err
	}
	sh := &cdt.Shaper{
		PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter,
		Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod,
	}
	s, err := cdt.NewSessionTLS(tls.Client(raw, tc), sh, cfg.secretSet, true, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if cfg.budget > 0 {
		s.SetBudget(cfg.budget)
	}
	if cfg.maxAge > 0 {
		s.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
	}
	return s, nil
}

func ownedTLSConfig(name, rawPin string) (*tls.Config, error) {
	pin, err := ownedTLSFingerprint(rawPin)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: cdt.TLSStreamALPNs(),
		// A user explicitly pins the certificate of the endpoint they own;
		// that trust anchor does not need the public system root pool.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("cdt: missing TLS certificate")
			}
			crt := cs.PeerCertificates[0]
			got := sha256.Sum256(crt.Raw)
			if subtle.ConstantTimeCompare(got[:], pin) != 1 {
				return errors.New("cdt: TLS certificate pin mismatch")
			}
			now := time.Now()
			if now.Before(crt.NotBefore) || now.After(crt.NotAfter) {
				return errors.New("cdt: TLS certificate outside its validity interval")
			}
			return crt.VerifyHostname(name)
		},
	}, nil
}
