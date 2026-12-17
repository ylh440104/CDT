package main

import (
	"bufio"

	"crypto/tls"
	"flag"
	"fmt"
	"golang.org/x/net/http2"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cdt/core"
	"cdt/internal/ownedcfg"
)

var lim *ipLimiter
var frontedMode bool

type connListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func (l *connListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, io.EOF
	}
	return c, nil
}

func (l *connListener) Close() error   { return nil }
func (l *connListener) Addr() net.Addr { return l.addr }

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func installTraceDump() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	go func() {
		for range sig {
			cdt.TraceDump()
		}
	}()
}

func main() {
	installTraceDump()
	listen := flag.String("listen", ":8443", "legacy TLS/HTTP listener; opt in explicitly alongside -tls-listen")
	tlsListen := flag.String("tls-listen", "", "dedicated TLS 1.3 TCP listener for owned endpoints, e.g. 127.0.0.1:8444")
	tlsActive := flag.Int("tls-max-active", 256, "maximum open connections on -tls-listen")
	tlsPending := flag.Int("tls-max-pending", 48, "maximum concurrent handshakes on -tls-listen")
	tlsRelaySession := flag.Int("tls-max-session-relays", cdt.DefaultOwnedSessionRelays, "maximum active target relay workers per dedicated TLS session")
	tlsRelayTotal := flag.Int("tls-max-relays", cdt.DefaultOwnedListenerRelays, "maximum active target relay workers across the dedicated TLS listener")
	cert := flag.String("cert", "", "")
	key := flag.String("key", "", "")
	secret := flag.String("secret", "", "")
	mask := flag.String("mask", "", "")
	flv := flag.String("flv", "", "")
	camo := flag.String("camo", "", "")
	fallback := flag.String("fallback", "", "")
	padMin := flag.Int("pad-min", 0, "")
	padMax := flag.Int("pad-max", 0, "")
	jitter := flag.Int("jitter", 0, "")
	profile := flag.String("profile", "video", "record profile; throughput uses large records without profile padding")
	rate := flag.Int("rate", 0, "")
	rateMod := flag.Bool("rate-modulate", true, "vary the shaping rate over time")
	plain := flag.Bool("plain", false, "")
	relay := flag.String("relay", "", "")
	relaySecret := flag.String("relay-secret", "", "")
	peer := flag.String("peer", "", "")
	sniAllow := flag.String("sni-allow", "", "")
	allowAny := flag.Bool("allow-any-sni", false, "")
	h2 := flag.Bool("h2", false, "")
	ownTLS := flag.Bool("owntls", false, "")
	quicAddr := flag.String("quic", "", "")
	quicCC := flag.String("quic-cc", "", "QUIC congestion controller: fixed (default) or cubic")
	brutalRate := flag.Float64("brutal-rate", 0, "fixed-rate QUIC send rate (Mbps), 0 keeps the configured/default rate")
	sctpAddr := flag.String("sctp", "", "listen for SCTP (IP protocol 132) on this address")
	sctpEncap := flag.Int("sctp-udp-encap", 0, "expect SCTP inside UDP on this port (RFC 6951), 0 disables")
	udp2Addr := flag.String("udp2", "", "")
	udp2Hop := flag.String("udp2-hop", "", "")
	reality := flag.String("reality", "", "extra hostnames to borrow for unauthenticated TLS, comma separated")
	hopRange := flag.String("hop-range", "", "extra TCP ports to serve, e.g. 20000-20010")
	echPublicName := flag.String("ech-public-name", "", "outer SNI shown to observers; enables ECH when set")
	echKeyFile := flag.String("ech-key-file", "", "persist the ECH key here so restarts keep the same config")
	serveCamo := flag.Bool("serve-camo", false, "answer unauthenticated TLS with the local page instead of relaying")
	secretOldFile := flag.String("secret-old-file", "", "comma separated secrets still accepted during rotation")
	rotatePeriod := flag.Duration("rotate-period", 0, "derive a new key every period from the master secret (0 disables)")
	rotateWindow := flag.Int("rotate-window", 1, "neighbouring rotation rounds also accepted, to absorb clock skew")
	fronted := flag.Bool("fronted", false, "")
	maxPerIP := flag.Int("max-conn-per-ip", 16, "")
	handshakeMs := flag.Int("handshake-ms", 2500, "")
	passMax := flag.Int64("pass-max", 1048576, "")
	secretFile := flag.String("secret-file", "", "")
	flag.Parse()
	var budget *cdt.OwnedRelayBudget
	if *tlsListen != "" {
		var err error
		budget, err = cdt.NewOwnedRelayBudget(*tlsRelaySession, *tlsRelayTotal)
		if err != nil {
			log.Fatal(err)
		}
	} else {
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "tls-max-session-relays" || f.Name == "tls-max-relays" {
				log.Fatal("cdt: relay limits require -tls-listen")
			}
		})
	}
	var ownedKeys *cdt.SecretSet
	if *tlsListen != "" {
		master, keys, err := ownedcfg.Load(ownedcfg.Inputs{
			Inline: *secret, File: *secretFile, Previous: *secretOldFile, Period: *rotatePeriod, Window: *rotateWindow,
		})
		if err != nil {
			log.Fatal(err)
		}
		*secret, ownedKeys = master, keys
	} else if *secretFile != "" {
		if b, err := os.ReadFile(*secretFile); err == nil {
			*secret = strings.TrimSpace(string(b))
		} else {
			log.Fatal(err)
		}
	}

	if *cert == "" || *key == "" || *secret == "" {
		if !*plain || *secret == "" {
			log.Println("cdt: -cert -key -secret are required")
			os.Exit(2)
		}
	}

	if *tlsListen != "" {
		// An explicitly requested dedicated listener should not also expose
		// the legacy default address. An explicit -listen can still enable both.
		legacyExplicit := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "listen" {
				legacyExplicit = true
			}
		})
		if !legacyExplicit {
			*listen = ""
		}
		if *plain || *maxPerIP < 1 || *tlsActive < 1 || *tlsActive > 65536 ||
			*tlsPending < 1 || *tlsPending > *tlsActive {
			log.Fatal("cdt: -tls-listen requires TLS, positive -max-conn-per-ip and 1 <= -tls-max-pending <= -tls-max-active <= 65536")
		}
		if *listen == "" && (*hopRange != "" || *ownTLS || *fronted || *serveCamo || *fallback != "" ||
			*reality != "" || *echPublicName != "") {
			log.Fatal("cdt: options for the legacy listener require a non-empty -listen address")
		}
	} else if *listen == "" {
		log.Fatal("cdt: -listen is required unless -tls-listen is set")
	}
	crt, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil && !*plain {
		if *tlsListen != "" {
			log.Fatal("cdt: cannot load owned TLS certificate and compatible private key")
		}
		log.Fatal(err)
	}
	if err := cdt.ConfigureQUICCongestion(*quicCC, *brutalRate); err != nil {
		log.Fatal(err)
	}
	if *brutalRate > 0 {
		log.Printf("cdt: fixed QUIC send rate %.1f Mbps", *brutalRate)
	}
	nextProtos := []string{"http/1.1"}
	if *h2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	tcfg := &tls.Config{
		Certificates: []tls.Certificate{crt},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	}
	if *echPublicName != "" {
		key, kerr := loadOrCreateECHKey(*echKeyFile, *echPublicName)
		if kerr != nil {
			log.Fatalf("cdt: ech: %v", kerr)
		}
		tcfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{
			{Config: key.Config, PrivateKey: key.PrivateKey},
		}
		log.Printf("cdt: ech enabled")
	}

	secSet := ownedKeys
	if secSet == nil {
		secKeys := [][]byte{[]byte(*secret)}
		for _, f := range strings.Split(*secretOldFile, ",") {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			b, rerr := os.ReadFile(f)
			if rerr != nil {
				log.Fatalf("cdt: old secret: %v", rerr)
			}
			if k := strings.TrimSpace(string(b)); k != "" {
				secKeys = append(secKeys, []byte(k))
			}
		}
		var serr error
		if *rotatePeriod > 0 {
			secSet, serr = cdt.RotatingSecrets([]byte(*secret), *rotatePeriod, *rotateWindow)
			if serr == nil {
				log.Printf("cdt: automatic key rotation every %s (round %d, window %d)", *rotatePeriod, secSet.Round(), *rotateWindow)
				if *secretOldFile != "" {
					log.Printf("cdt: -secret-old-file is ignored while rotation is enabled")
				}
			}
		} else {
			secSet, serr = cdt.NewSecretSet(secKeys...)
		}
		if serr != nil {
			log.Fatalf("cdt: %v", serr)
		}
		if secSet.Len() > 1 && *rotatePeriod <= 0 {
			log.Printf("cdt: %d secrets accepted (rotation window open)", secSet.Len())
		}
	} else if *rotatePeriod > 0 {
		log.Printf("cdt: owned TLS key rotation configured")
	} else if secSet.Len() > 1 {
		log.Printf("cdt: owned TLS accepts %d configured keys", secSet.Len())
	}
	sec := secSet
	// Path/ALPN/camo derivation must use the master, not a rotating round key,
	// otherwise the two ends derive different paths every round.
	secKey := []byte(*secret)
	if *flv == "" {
		*flv = cdt.DeriveFLVPath(secKey)
	}
	if *mask == "" {
		*mask = cdt.DeriveWSPath(secKey)
	}
	allow := splitCSV(*sniAllow)
	sh := &cdt.Shaper{PadMin: *padMin, PadMax: *padMax, JitterMs: *jitter, Profile: *profile, Rate: *rate, Modulate: *rateMod}
	page := cdt.NewCamo(*camo, secKey)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == *flv && cdt.CheckAndMarkTokenSet(sec, r.URL.Query().Get("token"), clientIP(r)) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			raw, brw, err := hj.Hijack()
			if err != nil {
				return
			}
			raw.SetDeadline(time.Time{})
			conn, err := cdt.AcceptFLV(raw, brw.Reader, r.URL.Path)
			if err != nil {
				raw.Close()
				return
			}
			s, err := cdt.NewSessionSet(conn, sh, sec, false)
			if err != nil {
				return
			}
			go keepalive(s)
			cdt.Relay(s)
			return
		}
		up := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
		if r.URL.Path == *mask && up && cdt.CheckAndMarkTokenSet(sec, r.Header.Get("Sec-WebSocket-Protocol"), clientIP(r)) {
			ws, err := cdt.AcceptWS(w, r)
			if err != nil {
				return
			}
			s, err := cdt.NewSessionSet(cdt.NewWSStream(ws), sh, sec, false)
			if err != nil {
				return
			}
			go keepalive(s)
			cdt.Relay(s)
			return
		}
		page.ServeHTTP(w, r)
	})

	if *peer != "" {
		cdt.PeerAddr = *peer
		cdt.PeerSecret = []byte(*relaySecret)
	}
	if *relay != "" {
		ln2, err := net.Listen("tcp", *relay)
		if err != nil {
			log.Fatal(err)
		}
		go cdt.ServeRelay(ln2, []byte(*relaySecret))
		log.Printf("cdt: relay listening on %s", *relay)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Use the same HTTP/2 settings a stock nginx advertises. The standard
	// library's defaults (250 streams, 1 MiB frames/windows, 5 SETTINGS entries)
	// are a readable fingerprint of a Go server.
	if herr := http2.ConfigureServer(srv, &http2.Server{
		MaxConcurrentStreams:         128,
		MaxReadFrameSize:             16777215,
		MaxUploadBufferPerStream:     262144,
		MaxUploadBufferPerConnection: 1 << 20,
	}); herr != nil {
		log.Printf("cdt: http2 config: %v", herr)
	}

	// Sessions that extra connections may attach to, for multipath. Declared
	// before the listeners so every transport can share the same registry.
	bonds := cdt.NewBondRegistry()
	if *quicAddr != "" {
		lq, err := cdt.ListenQUICSessions(*quicAddr, crt, cdt.ALPNH3, sh, sec, bonds)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("cdt: quic listening on %s alpn=%s", *quicAddr, cdt.ALPNH3)
		go func() {
			for {
				s, err := lq.AcceptSession()
				if err != nil {
					return
				}
				go keepalive(s)
				go cdt.Relay(s)
			}
		}()
	}
	if *sctpAddr != "" {
		if berr := cdt.EnableSCTPLargeBuffers(); berr != nil {
			log.Printf("cdt: sctp large buffers unavailable (%v), throughput will be capped by net.core limits", berr)
		}
		if *sctpEncap > 0 {
			// The receive side of RFC 6951 is a namespace sysctl, not a socket
			// option: a listener has no association yet, so setsockopt is a
			// no-op there. Write the sysctl and report the previous value so the
			// operator can see what changed.
			prev, eerr := cdt.EnableSCTPUDPEncap(*sctpEncap)
			if eerr != nil {
				log.Fatalf("cdt: sctp udp encapsulation: %v", eerr)
			}
			log.Printf("cdt: net.sctp.udp_port %d -> %d", prev, *sctpEncap)
		}
		ls, serr := cdt.ListenSCTP(*sctpAddr, *sctpEncap)
		if serr != nil {
			log.Fatalf("cdt: sctp: %v", serr)
		}
		if *sctpEncap > 0 {
			log.Printf("cdt: sctp listening on %s (protocol 132), udp encapsulation on %d", *sctpAddr, *sctpEncap)
		} else {
			log.Printf("cdt: sctp listening on %s (protocol 132)", *sctpAddr)
		}
		go func() {
			for {
				conn, aerr := ls.Accept()
				if aerr != nil {
					return
				}
				s, herr := cdt.NewSessionSet(conn, sh, sec, false)
				if herr != nil {
					log.Printf("cdt: sctp session handshake failed: %v", herr)
					continue
				}
				go keepalive(s)
				go cdt.Relay(s)
			}
		}()
	}
	if *udp2Addr != "" {
		var hopPorts []int
		if *udp2Hop != "" {
			lo, hi, ok := parseHopRange(*udp2Hop)
			if !ok {
				log.Fatalf("cdt: invalid -udp2-hop %q (want e.g. 20000-20010)", *udp2Hop)
			}
			if hi-lo+1 > 64 {
				log.Fatalf("cdt: -udp2-hop spans %d ports, limit is 64", hi-lo+1)
			}
			for p := lo; p <= hi; p++ {
				hopPorts = append(hopPorts, p)
			}
			log.Printf("cdt: udp2 hop ports %d-%d", lo, hi)
		}
		lu, err := cdt.ListenUDP2Hop(*udp2Addr, hopPorts, 50, secKey)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("cdt: udp2 listening on %s", *udp2Addr)
		go func() {
			for {
				conn, err := lu.Accept()
				if err != nil {
					return
				}
				s, err := cdt.NewSessionSet(conn, sh, sec, false)
				if err != nil {
					// A silent drop here looks like a hung tunnel on the client.
					log.Printf("cdt: udp2 session handshake failed: %v", err)
					continue
				}
				go keepalive(s)
				go cdt.Relay(s)
			}
		}()
	}
	if *tlsListen != "" {
		owned, err := net.Listen("tcp", *tlsListen)
		if err != nil {
			log.Fatal(err)
		}
		run := func() {
			log.Fatal(serveBoundedOwnedTLS(owned, crt, sec, sh, *maxPerIP, *tlsActive, *tlsPending, 10*time.Second, budget))
		}
		if *listen == "" {
			run()
			return
		}
		go run()
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	lim = newIPLimiter(*maxPerIP)
	frontedMode = *fronted
	cl := &connListener{ch: make(chan net.Conn, 256), addr: ln.Addr()}
	// Names borrowed for active-probe resistance.
	realityNames := realityNames(*reality)
	log.Printf("cdt: reality relay names: %d", len(realityNames))
	go srv.Serve(cl)

	log.Printf("cdt: dual-face listening on %s mask=%s fallback=%s", *listen, *mask, *fallback)
	if *plain {
		log.Printf("cdt: plain mode, terminate TLS at the front proxy")
		if *hopRange != "" {
			for _, hp := range hopListeners(*hopRange) {
				go srv.Serve(hp)
			}
		}
		log.Fatal(srv.Serve(ln))
	}
	serve := func(l net.Listener) {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// Size the socket buffers before TLS: the server mostly writes, and a
			// larger send buffer keeps BBR from stalling on kernel backpressure.
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetReadBuffer(1 << 20)
				tc.SetWriteBuffer(4 << 20)
				setCongestion(tc, "brutal")
			}
			ip := remoteIP(c)
			if !lim.acquire(ip) {
				c.Close()
				continue
			}
			go func(c net.Conn, ip string) {
				defer lim.release(ip)
				route(c, cl.ch, tcfg, sec, *fallback, allow, *passMax, *allowAny, *handshakeMs, sh, *flv, crt, *ownTLS, nextProtos, *serveCamo, bonds, realityNames)
			}(c, ip)
		}
	}
	if *hopRange != "" {
		for _, hp := range hopListeners(*hopRange) {
			go serve(hp)
		}
	}
	serve(ln)
}

func route(c net.Conn, ch chan<- net.Conn, tcfg *tls.Config, sec *cdt.SecretSet, fb string, allow []string, passMax int64, anySNI bool, hsMs int, sh *cdt.Shaper, flvPath string, crt tls.Certificate, ownTLS bool, nextProtos []string, serveCamo bool, bonds *cdt.BondRegistry, reality []string) {
	c.SetReadDeadline(time.Now().Add(time.Duration(hsMs) * time.Millisecond))
	head, err := cdt.ReadHello(c)
	if err != nil {
		passthrough(c, head, "", fb, allow, passMax, anySNI)
		return
	}
	sni, sid, _, perr := cdt.ParseClientHello(head)
	// Authentication failures are normal for unauthenticated probes. Never log
	// the supplied SNI, SID, or validation error here.
	authed := perr == nil && cdt.CheckAndMarkSIDSet(sec, sni, sid, remoteIP(c))
	if frontedMode {
		authed = true
	}
	// Authentication state is intentionally not logged: it depends on private
	// session material and is not useful to unauthenticated observers.
	if !authed {
		// Borrowed names are relayed to the real site even when the camouflage
		// page is enabled. A prober then sees the genuine certificate and pages
		// of that company, which is the whole point of borrowing the name.
		if isRealityName(reality, sni) {
			passthrough(c, head, sni, "", reality, passMax, false)
			return
		}
		if serveCamo {
			// Terminate TLS with this host's own certificate and hand the
			// decrypted stream to the local HTTP handler, which serves the
			// camouflage page. Relaying would loop, because the name points here.
			tc, ok := serveCamoTLS(c, head, tcfg, crt, ownTLS, nextProtos)
			if !ok {
				return
			}
			select {
			case ch <- tc:
			default:
				tc.Close()
			}
			return
		}
		passthrough(c, head, sni, fb, allow, passMax, anySNI)
		return
	}
	c.SetReadDeadline(time.Time{})
	var tc net.Conn
	alpn := ""
	if ownTLS {
		rest := c
		if len(head) >= 5 {
			rl := int(head[3])<<8 | int(head[4])
			if 5+rl < len(head) {
				rest = &cdt.PrefixConn{Conn: c, Pre: head[5+rl:]}
			}
		}
		t13, err := cdt.HandshakeTLS13(rest, head, crt, nextProtos)
		if err != nil {
			c.Close()
			return
		}
		tc = t13
		alpn = t13.NegotiatedProtocol()
	} else {
		ts := tls.Server(&cdt.PrefixConn{Conn: c, Pre: head}, tcfg)
		c.SetDeadline(time.Now().Add(15 * time.Second))
		if err := ts.Handshake(); err != nil {
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		tc = ts
		alpn = ts.ConnectionState().NegotiatedProtocol
	}
	if alpn == "h2" {
		br := bufio.NewReader(tc)
		tc.SetReadDeadline(time.Now().Add(10 * time.Second))
		p, _ := br.Peek(len(h2Preface))
		tc.SetReadDeadline(time.Time{})
		if string(p) == h2Preface {
			conn, err := cdt.AcceptH2(tc, br, flvPath, func(tok string) bool {
				return cdt.CheckAndMarkTokenSet(sec, tok, remoteIP(c))
			})
			if err != nil {
				tc.Close()
				return
			}
			s, err := cdt.NewSessionBonded(conn, sh, sec, bonds)
			if err != nil {
				return
			}
			// A nil session means this connection joined an existing one as an
			// extra path; it has no streams of its own to serve.
			if s == nil {
				return
			}
			go keepalive(s)
			cdt.Relay(s)
			return
		}
		tc = &cdt.PeekConn{Reader: br, Conn: tc}
	}
	select {
	case ch <- tc:
	default:
		c.Close()
	}
}

func passthrough(c net.Conn, head []byte, sni, fb string, allow []string, passMax int64, anySNI bool) {
	c.SetReadDeadline(time.Time{})
	if sni == "" || net.ParseIP(sni) != nil || strings.ContainsAny(sni, "/\\:@ ") {
		c.Close()
		return
	}
	if len(allow) == 0 && !anySNI {
		c.Close()
		return
	}
	if len(allow) > 0 && !containsFold(allow, sni) {
		c.Close()
		return
	}
	target := fb
	if target == "" {
		if sni == "" {
			c.Close()
			return
		}
		target = sni + ":443"
	}
	u, err := net.DialTimeout("tcp", target, 8*time.Second)
	if err != nil {
		c.Close()
		return
	}
	if len(head) > 0 {
		if _, err := u.Write(head); err != nil {
			c.Close()
			u.Close()
			return
		}
	}
	cdt.BridgeLimited(c, u, passMax)
}

func keepalive(s *cdt.Session) {
	t := time.NewTicker(time.Duration(25+time.Now().UnixNano()%20) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.Closed():
			return
		case <-t.C:
			if s.Ping() != nil {
				return
			}
		}
	}
}

func clientIP(r *http.Request) string {
	if frontedMode {
		if v := r.Header.Get("CF-Connecting-IP"); v != "" {
			return v
		}
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			if i := strings.IndexByte(v, ','); i > 0 {
				return strings.TrimSpace(v[:i])
			}
			return strings.TrimSpace(v)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func splitCSV(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func remoteIP(c net.Conn) string {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

// hopListeners opens the extra ports used for port hopping. iptables REDIRECT
// keeps working as before; this is an alternative that does not need NAT.
func hopListeners(spec string) []net.Listener {
	lo, hi, ok := parseHopRange(spec)
	if !ok {
		log.Fatalf("cdt: invalid -hop-range %q (want e.g. 20000-20010)", spec)
	}
	const maxHopPorts = 64
	if hi-lo+1 > maxHopPorts {
		log.Fatalf("cdt: -hop-range spans %d ports, limit is %d", hi-lo+1, maxHopPorts)
	}
	var out []net.Listener
	for p := lo; p <= hi; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			log.Printf("cdt: hop port %d unavailable: %v", p, err)
			continue
		}
		log.Printf("cdt: hop listening on %d", p)
		out = append(out, ln)
	}
	if len(out) == 0 {
		log.Fatalf("cdt: -hop-range %q opened no ports", spec)
	}
	return out
}

func parseHopRange(spec string) (int, int, bool) {
	i := strings.IndexByte(spec, '-')
	if i <= 0 {
		return 0, 0, false
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(spec[:i]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(spec[i+1:]))
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, false
	}
	return lo, hi, true
}

// serveCamoTLS completes the TLS handshake for an unauthenticated visitor so the
// local HTTP handler can answer with the decoy page.
func serveCamoTLS(c net.Conn, head []byte, tcfg *tls.Config, crt tls.Certificate, ownTLS bool, nextProtos []string) (net.Conn, bool) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if ownTLS {
		rest := c
		if len(head) >= 5 {
			rl := int(head[3])<<8 | int(head[4])
			if 5+rl < len(head) {
				rest = &cdt.PrefixConn{Conn: c, Pre: head[5+rl:]}
			}
		}
		t13, err := cdt.HandshakeTLS13(rest, head, crt, nextProtos)
		if err != nil {
			c.Close()
			return nil, false
		}
		c.SetDeadline(time.Time{})
		return t13, true
	}
	ts := tls.Server(&cdt.PrefixConn{Conn: c, Pre: head}, tcfg)
	if err := ts.Handshake(); err != nil {
		c.Close()
		return nil, false
	}
	c.SetDeadline(time.Time{})
	return ts, true
}
