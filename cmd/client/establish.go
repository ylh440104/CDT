package main

import (
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"time"

	utls "github.com/refraction-networking/utls"

	"cdt/core"
)

// establish builds one carrier connection: a TCP socket with sized buffers, an
// optional SNI split, a uTLS TLS 1.3 handshake (with ECH when configured) and
// the h2 / flv / ws framing on top. It is separate from dial so a session can
// open several carriers and bond them.
func (t *tunnel) establish(server, trans string) (cdt.Conn, error) {
	cfg := t.cfg
	network := "tcp"
	if cfg.family == "4" {
		network = "tcp4"
	} else if cfg.family == "6" {
		network = "tcp6"
	}
	to := cfg.dialTO
	if to <= 0 {
		to = 5 * time.Second
	}
	d := &net.Dialer{Timeout: to}
	raw, err := d.Dial(network, server)
	if err != nil {
		return nil, err
	}
	// Deliberately no SetReadBuffer/SetWriteBuffer here. Calling setsockopt for
	// SO_RCVBUF disables the kernel's receive-buffer autotuning for this socket and
	// pins the window at 2x net.core.rmem_max (208 KB on a default host), which
	// caps a long fat path far below what tcp_rmem would allow. Letting the kernel
	// size it is what actually fills the link.
	host := server
	if h, _, err := net.SplitHostPort(server); err == nil {
		host = h
	}
	sni := cfg.sni
	if len(cfg.sniPool) > 0 {
		sni = t.pickSNI()
	} else if sni == "" {
		sni = host
	}
	protos := []string{"h2", "http/1.1"}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		raw.Close()
		return nil, err
	}
	for i := range spec.Extensions {
		if a, ok := spec.Extensions[i].(*utls.ALPNExtension); ok {
			a.AlpnProtocols = protos
		}
	}
	var hs net.Conn = raw
	if cfg.sniSplit > 0 {
		hs = &sniSplitConn{Conn: raw, splitAt: cfg.sniSplit, disorder: cfg.sniDisord, delay: cfg.sniDelay}
	}
	ucfg := &utls.Config{
		ServerName:            sni,
		NextProtos:            protos,
		InsecureSkipVerify:    !cfg.cdn,
		VerifyPeerCertificate: verifyHook(cfg),
		// The Chrome spec we replay has no pre_shared_key extension, so utls
		// cannot attach a cached ticket during a repeat handshake and panics
		// instead of degrading. Skip resumption in that case rather than crash
		// the whole client on the second connection.
		PreferSkipResumptionOnNilExtension: true,
	}
	if t.tlsCache != nil {
		ucfg.ClientSessionCache = t.tlsCache.For(cfg.echConfig, sni)
	}
	if cfg.echConfig != "" {
		list, derr := base64.StdEncoding.DecodeString(cfg.echConfig)
		if derr != nil {
			raw.Close()
			return nil, errors.New("cdt: invalid ECH configuration")
		}
		config, derr := cdt.ECHConfigFromList(list)
		if derr != nil {
			raw.Close()
			return nil, errors.New("cdt: invalid ECH configuration")
		}
		outer, _, _, derr := cdt.ParseECHConfig(config)
		if derr != nil || outer == "" {
			raw.Close()
			return nil, errors.New("cdt: invalid ECH configuration")
		}
		ucfg.EncryptedClientHelloConfigList = list
	}
	uc := utls.UClient(hs, ucfg, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		raw.Close()
		return nil, err
	}
	if len(ucfg.EncryptedClientHelloConfigList) > 0 {
		foundECH := false
		for _, ext := range uc.Extensions {
			if _, ok := ext.(utls.EncryptedClientHelloExtension); ok {
				foundECH = true
				break
			}
		}
		if !foundECH {
			uc.Extensions = append(uc.Extensions, utls.BoringGREASEECH())
		}
	}
	if err := uc.BuildHandshakeState(); err != nil {
		raw.Close()
		return nil, err
	}
	sidName := sni
	if len(ucfg.EncryptedClientHelloConfigList) > 0 {
		if cfgBytes, cerr := cdt.ECHConfigFromList(ucfg.EncryptedClientHelloConfigList); cerr == nil {
			if outer, _, _, perr := cdt.ParseECHConfig(cfgBytes); perr == nil && outer != "" {
				sidName = outer
			}
		}
	}
	uc.HandshakeState.Hello.SessionId = cdt.MakeSIDSet(cfg.secretSet, sidName)
	if err := uc.MarshalClientHello(); err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	if err := uc.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	if len(ucfg.EncryptedClientHelloConfigList) > 0 && !uc.ConnectionState().ECHAccepted {
		raw.Close()
		return nil, errors.New("cdt: ECH was configured but the server did not confirm it")
	}
	raw.SetDeadline(time.Time{})
	if trans == "flv" || trans == "h2" {
		target := cfg.flvPath + "?token=" + url.QueryEscape(cdt.MakeTokenSet(cfg.secretSet))
		var c cdt.Conn
		if trans == "h2" {
			c, err = cdt.DialH2(uc, sni, target)
		} else {
			c, err = cdt.DialFLV(uc, sni, target)
		}
		if err != nil {
			uc.Close()
			return nil, err
		}
		return c, nil
	}
	ws, err := cdt.DialWS(uc, sni, cfg.path, cdt.MakeTokenSet(cfg.secretSet))
	if err != nil {
		uc.Close()
		return nil, err
	}
	return cdt.NewWSStream(ws), nil
}
