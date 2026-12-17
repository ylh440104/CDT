// Package diag distinguishes local network faults from on-path interference by
// comparing reachability of several independent targets.
package diag

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"syscall"
	"time"
)

// Kind classifies a single probe outcome.
type Kind string

const (
	KindOK      Kind = "ok"
	KindDNS     Kind = "dns"
	KindTimeout Kind = "timeout"
	KindReset   Kind = "reset"
	KindRefused Kind = "refused"
	KindUnreach Kind = "unreachable"
	KindTLS     Kind = "tls-error"
)

// Outcome is one probe result.
type Outcome struct {
	Name    string        `json:"name"`
	Target  string        `json:"target"`
	Kind    Kind          `json:"kind"`
	Latency time.Duration `json:"latency_ms"`
	Detail  string        `json:"detail,omitempty"`
}

// OK reports whether the probe succeeded end to end.
func (o Outcome) OK() bool { return o.Kind == KindOK }

// Options configures a run.
type Options struct {
	Server    string
	ServerSNI string
	Inside    string
	Outside   string
	Timeout   time.Duration
}

func (o Options) withDefaults() Options {
	if o.Inside == "" {
		o.Inside = "www.baidu.com:443"
	}
	if o.Outside == "" {
		o.Outside = "1.1.1.1:443"
	}
	if o.Timeout <= 0 {
		o.Timeout = 6 * time.Second
	}
	return o
}

// Report is the full diagnosis.
type Report struct {
	Probes  []Outcome `json:"probes"`
	Verdict string    `json:"verdict"`
	Advice  []string  `json:"advice"`
}

// Run executes the probes and classifies the result.
func Run(ctx context.Context, opts Options) Report {
	opts = opts.withDefaults()
	var probes []Outcome
	probes = append(probes, probeTCP(ctx, "inside", opts.Inside, opts.Timeout))
	probes = append(probes, probeTCP(ctx, "outside", opts.Outside, opts.Timeout))
	if opts.Server != "" {
		probes = append(probes, probeTCP(ctx, "server-tcp", opts.Server, opts.Timeout))
		sni := opts.ServerSNI
		if sni == "" {
			sni = hostOf(opts.Server)
		}
		probes = append(probes, probeTLS(ctx, "server-tls", opts.Server, sni, opts.Timeout))
	}
	verdict, advice := Classify(probes)
	return Report{Probes: probes, Verdict: verdict, Advice: advice}
}

func hostOf(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func probeTCP(ctx context.Context, name, target string, timeout time.Duration) Outcome {
	o := Outcome{Name: name, Target: target}
	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", target)
	o.Latency = time.Since(start)
	if err != nil {
		o.Kind, o.Detail = classifyErr(err)
		return o
	}
	c.Close()
	o.Kind = KindOK
	return o
}

func probeTLS(ctx context.Context, name, target, sni string, timeout time.Duration) Outcome {
	o := Outcome{Name: name, Target: target}
	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		o.Latency = time.Since(start)
		o.Kind, o.Detail = classifyErr(err)
		return o
	}
	defer raw.Close()
	deadline := time.Now().Add(timeout)
	raw.SetDeadline(deadline)
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	tc := tls.Client(raw, cfg)
	err = tc.HandshakeContext(ctx)
	o.Latency = time.Since(start)
	if err != nil {
		o.Kind, o.Detail = classifyErr(err)
		return o
	}
	o.Kind = KindOK
	return o
}

func classifyErr(err error) (Kind, string) {
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return KindTimeout, "no response before deadline"
	}
	var operr *net.OpError
	if errors.As(err, &operr) {
		var errno syscall.Errno
		if errors.As(operr.Err, &errno) {
			switch errno {
			case syscall.ECONNRESET:
				return KindReset, "connection reset"
			case syscall.ECONNREFUSED:
				return KindRefused, "connection refused"
			case syscall.EHOSTUNREACH, syscall.ENETUNREACH:
				return KindUnreach, "host unreachable"
			}
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return KindDNS, "dns failure"
	}
	if strings.Contains(err.Error(), "certificate") {
		return KindTLS, err.Error()
	}
	return KindTLS, err.Error()
}

// Classify maps probe outcomes onto a verdict plus advice.
func Classify(probes []Outcome) (string, []string) {
	get := func(name string) (Outcome, bool) {
		for _, p := range probes {
			if p.Name == name {
				return p, true
			}
		}
		return Outcome{}, false
	}
	inside, hasInside := get("inside")
	outside, hasOutside := get("outside")
	srvTCP, hasSrv := get("server-tcp")
	srvTLS, hasTLS := get("server-tls")

	if hasInside && !inside.OK() {
		return "local-network", []string{
			"the domestic control target is unreachable, so the local link, DNS or uplink is at fault",
			"check the local network before blaming the tunnel",
		}
	}
	if hasOutside && !outside.OK() {
		if hasSrv && !srvTCP.OK() {
			return "blocked-path", []string{
				"both the outside control target and the server are unreachable while domestic traffic works",
				"this looks like egress filtering rather than a server fault",
			}
		}
		return "external-degraded", []string{
			"domestic works but the outside control target does not",
			"test again later; sensitive periods raise loss against whole hosting ranges",
		}
	}
	if hasSrv && !srvTCP.OK() {
		switch srvTCP.Kind {
		case KindRefused:
			return "server-port-closed", []string{
				"the address answers but the port is closed: the service may be down or moved",
			}
		case KindTimeout:
			return "server-unreachable", []string{
				"domestic and outside traffic both work, but the server address does not answer",
				"the server IP is probably blackholed; switch endpoint or address",
			}
		}
		return "server-unreachable", []string{"the server address does not answer"}
	}
	if hasTLS && !srvTLS.OK() {
		switch srvTLS.Kind {
		case KindTimeout:
			return "silent-drop", []string{
				"TCP connects but the TLS handshake never completes: the ClientHello is being dropped",
				"this is the silent-drop pattern; rotate the server address or the fronting name",
			}
		case KindReset:
			return "reset-injected", []string{
				"the handshake was reset mid-flight; something is terminating the connection",
			}
		case KindTLS:
			// A clean EOF right after the ClientHello means the peer never saw it:
			// either the record was dropped upstream or the server closed on its
			// own handshake timeout. Both point at the ClientHello path.
			if strings.Contains(strings.ToLower(srvTLS.Detail), "eof") {
				return "clienthello-dropped", []string{
					"TCP connects but the handshake ends with EOF instead of a response",
					"the ClientHello likely never reached the server: upstream dropping or a blocked fronting name",
				}
			}
		}
		return "tls-blocked", []string{"the TLS handshake failed: " + srvTLS.Detail}
	}
	if hasSrv && hasTLS {
		return "ok", []string{"all probes succeeded; no interference detected at this time"}
	}
	return "partial", []string{"not enough probes to classify"}
}
