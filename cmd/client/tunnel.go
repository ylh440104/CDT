package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log"
	mrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"cdt/core"
)

func (t *tunnel) dial(server string) (*cdt.Session, error) {
	cfg := t.cfg
	rawServer := server
	if cfg.hopFrom > 0 && cfg.hopTo >= cfg.hopFrom {
		if h, _, err := net.SplitHostPort(server); err == nil {
			port := cfg.hopFrom + mrand.IntN(cfg.hopTo-cfg.hopFrom+1)
			server = net.JoinHostPort(h, strconv.Itoa(port))
		}
	}
	if cfg.dialJitter > 0 {
		time.Sleep(time.Duration(mrand.IntN(cfg.dialJitter)) * time.Millisecond)
	}
	trans := cfg.transport
	if trans == "auto" {
		trans = t.resolveTransport(server)
	}
	if trans == "tls" {
		return t.dialOwnedTLS(server)
	}
	if trans == "sctp" {
		// SCTP is the transport that escapes TCP congestion control entirely
		// while still being a stream protocol with its own multi-streaming.
		// Platforms without a kernel stack report ErrSCTPUnsupported so the
		// caller can pick something else instead of hanging.
		saddr := rawServer
		if cfg.sctpServer != "" {
			saddr = cfg.sctpServer
		}
		c, serr := cdt.DialSCTP(saddr, 10*time.Second, cfg.sctpEncap)
		if serr != nil {
			return nil, serr
		}
		sha := &cdt.Shaper{
			PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter,
			Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod,
		}
		sess, nerr := cdt.NewSession(c, sha, []byte(cfg.secret), true)
		if nerr != nil {
			return nil, nerr
		}
		if cfg.budget > 0 {
			sess.SetBudget(cfg.budget)
		}
		if cfg.maxAge > 0 {
			sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
		}
		return sess, nil
	}
	if trans == "udp2" {
		mbps := 50.0
		_ = cfg.rate
		// For UDP the hop range becomes a destination port pool: every packet
		// picks a port, which defeats single-port blocking and spreads the flow
		// across port numbers instead of pinning one per connection.
		var ports []int
		if cfg.hopFrom > 0 && cfg.hopTo >= cfg.hopFrom {
			for p := cfg.hopFrom; p <= cfg.hopTo; p++ {
				ports = append(ports, p)
			}
		}
		uaddr := rawServer
		if len(ports) == 0 {
			uaddr = server
		}
		c, uerr := cdt.DialUDP2Hop(uaddr, cfg.secret, mbps, ports)
		if uerr != nil {
			return nil, uerr
		}
		sess, serr := cdt.NewSession(c, &cdt.Shaper{PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter, Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod}, []byte(cfg.secret), true)
		if serr != nil {
			return nil, serr
		}
		if cfg.budget > 0 {
			sess.SetBudget(cfg.budget)
		}
		if cfg.maxAge > 0 {
			sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
		}
		return sess, nil
	}
	if trans == "quic" {
		// QUIC may listen on its own address; the TCP endpoint is used for the
		// TLS-based transports, so auto mode needs this override.
		qaddr := server
		if cfg.quicServer != "" {
			qaddr = cfg.quicServer
		}
		host := qaddr
		if h, _, e := net.SplitHostPort(qaddr); e == nil {
			host = h
		}
		qsni := cfg.sni
		if len(cfg.sniPool) > 0 {
			qsni = t.pickSNI()
		} else if qsni == "" {
			qsni = host
		}
		pin := loadPin(cfg.pin, cfg.tofu).verify
		// With multipath, open several streams on ONE connection: separate
		// ordered lanes over a single five-tuple, so one lane's loss does not
		// stall the session and the traffic still looks like one QUIC flow.
		if cfg.multipath > 1 {
			conns, qerr := cdt.DialQUICMulti(qaddr, qsni, cdt.ALPNH3, cfg.multipath, pin)
			if qerr != nil {
				return nil, qerr
			}
			sha := &cdt.Shaper{
				PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter,
				Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod,
			}
			sess, serr := cdt.NewSessionMulti(conns[0], sha, cfg.secretSet)
			if serr != nil {
				for _, extra := range conns[1:] {
					extra.Close()
				}
				return nil, serr
			}
			for _, extra := range conns[1:] {
				if aerr := sess.AddPath(extra, cfg.secretSet, true); aerr != nil {
					log.Printf("cdt: QUIC lane attach failed")
				}
			}
			if cfg.budget > 0 {
				sess.SetBudget(cfg.budget)
			}
			if cfg.maxAge > 0 {
				sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
			}
			return sess, nil
		}
		c, qerr := cdt.DialQUIC(qaddr, qsni, cdt.ALPNH3, pin)
		if qerr != nil {
			return nil, qerr
		}
		sess, serr := cdt.NewSession(c, &cdt.Shaper{PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter, Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod}, []byte(cfg.secret), true)
		if serr != nil {
			return nil, serr
		}
		if cfg.budget > 0 {
			sess.SetBudget(cfg.budget)
		}
		if cfg.maxAge > 0 {
			sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
		}
		return sess, nil
	}
	tr, err := t.establish(server, trans)
	if err != nil {
		return nil, err
	}
	sha := &cdt.Shaper{
		PadMin:   cfg.padMin,
		PadMax:   cfg.padMax,
		JitterMs: cfg.jitter,
		Profile:  cfg.profile,
		Rate:     cfg.rate,
		Modulate: cfg.rateMod,
	}
	var sess *cdt.Session
	if cfg.multipath > 1 {
		sess, err = cdt.NewSessionMulti(tr, sha, cfg.secretSet)
	} else {
		sess, err = cdt.NewSessionSet(tr, sha, cfg.secretSet, true)
	}
	if err != nil {
		return nil, err
	}
	if cfg.multipath > 1 {
		// Bond extra carriers to this session. Frames then rotate across all of
		// them, so one lossy connection no longer caps the whole stream.
		for i := 1; i < cfg.multipath; i++ {
			idx := i + 1
			go func() {
				c2, eerr := t.establish(server, trans)
				if eerr != nil {
					log.Printf("cdt: multipath carrier %d failed", idx)
					return
				}
				if aerr := sess.AddPath(c2, cfg.secretSet, true); aerr != nil {
					log.Printf("cdt: multipath carrier %d attach failed", idx)
				}
			}()
		}
	}
	if cfg.budget > 0 {
		sess.SetBudget(cfg.budget)
	}
	if cfg.maxAge > 0 {
		sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
	}
	return sess, nil
}

type pinStore struct {
	mu   sync.Mutex
	pin  string
	path string
}

// normalizePin accepts the forms openssl and browser UIs print: upper or lower
// case, with or without colons and surrounding spaces.
func normalizePin(s string) string {
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return strings.ToLower(strings.TrimSpace(s))
}

func loadPin(pin, path string) *pinStore {
	p := &pinStore{pin: normalizePin(pin), path: path}
	if p.pin == "" && path != "" {
		if b, err := os.ReadFile(path); err == nil {
			p.pin = normalizePin(string(b))
		}
	}
	return p
}

func (p *pinStore) verify(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("cdt: no peer certificate")
	}
	sum := sha256.Sum256(rawCerts[0])
	got := hex.EncodeToString(sum[:])
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pin == "" {
		if p.path == "" {
			return errors.New("cdt: -pin or -tofu is required")
		}
		if err := os.WriteFile(p.path, []byte(got+"\n"), 0600); err != nil {
			return err
		}
		p.pin = got
		return nil
	}
	if got != p.pin {
		return errors.New("cdt: pin mismatch")
	}
	return nil
}
func verifyHook(cfg config) func([][]byte, [][]*x509.Certificate) error {
	if cfg.cdn {
		return nil
	}
	return loadPin(cfg.pin, cfg.tofu).verify
}
