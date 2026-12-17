package cdt

import (
	"crypto/aes"
	stdcipher "crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"runtime"
	"time"

	"golang.org/x/sys/cpu"
)

// ALPNTLSStream identifies directly terminated CDT over TLS. It is not HTTP.
const ALPNTLSStream = "cdt/1"
const ALPNTLSStreamAESGCM = "cdt/1-aes256gcm"

// TLSStreamALPNs advertises an accelerated, independently keyed inner AEAD
// only where the platform's constant-time AES-GCM implementation is available.
// The interoperable ChaCha20-Poly1305 mode remains available on every platform.
func TLSStreamALPNs() []string {
	if hasHardwareGCM() {
		return []string{ALPNTLSStreamAESGCM, ALPNTLSStream}
	}
	return []string{ALPNTLSStream}
}

func hasHardwareGCM() bool {
	switch runtime.GOARCH {
	case "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	default:
		return false
	}
}

func tlsStreamCodec(c2s, s2c []byte, client bool, mode string) (*codec, error) {
	if mode == ALPNTLSStream {
		return newCodec(c2s, s2c, client)
	}
	if mode != ALPNTLSStreamAESGCM || !hasHardwareGCM() {
		return nil, errors.New("cdt: unsupported TLS stream application AEAD")
	}
	key := func(base []byte, role string) (stdcipher.AEAD, error) {
		dir := []byte("cdt/1-aes256gcm " + role)
		b, err := aes.NewCipher(hkdf(base, nil, dir, 32))
		if err != nil {
			return nil, err
		}
		return stdcipher.NewGCM(b)
	}
	forward, err := key(c2s, "client to server")
	if err != nil {
		return nil, err
	}
	reverse, err := key(s2c, "server to client")
	if err != nil {
		return nil, err
	}
	if !client {
		forward, reverse = reverse, forward
	}
	return &codec{send: cipher{aead: forward}, recv: cipher{aead: reverse}}, nil
}

type tlsStream struct{ *tls.Conn }

func (c tlsStream) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	pipeAdd(&pipeTransport, n)
	return n, err
}

// Session.Ping sends an authenticated CDT control frame; TLS needs no extra
// carrier-level message.
func (tlsStream) Ping() error { return nil }

// NewSessionTLS negotiates TLS 1.3 and then the normal CDT authenticated key
// exchange, with one absolute setup timeout covering both. The caller provides
// a TLS connection from an explicitly configured client or server.
func NewSessionTLS(tc *tls.Conn, sh *Shaper, set *SecretSet, client bool, timeout time.Duration) (*Session, error) {
	if timeout <= 0 {
		return nil, closeTLSError(tc, errors.New("cdt: invalid TLS setup timeout"))
	}
	return newSessionTLSUntil(tc, sh, set, client, time.Now().Add(timeout), false)
}

// NewOwnedServerSessionTLS starts the same wire protocol with an absolute
// deadline anchored to acceptance by the dedicated server listener.
func NewOwnedServerSessionTLS(tc *tls.Conn, sh *Shaper, set *SecretSet, deadline time.Time) (*Session, error) {
	return newSessionTLSUntil(tc, sh, set, false, deadline, true)
}

func newSessionTLSUntil(tc *tls.Conn, sh *Shaper, set *SecretSet, client bool, deadline time.Time, owned bool) (*Session, error) {
	if owned && !deadline.After(time.Now()) {
		return nil, closeTLSError(tc, errors.New("cdt: dedicated TLS setup deadline elapsed"))
	}
	if err := tc.SetDeadline(deadline); err != nil {
		return nil, closeTLSError(tc, err)
	}
	if err := tc.Handshake(); err != nil {
		return nil, closeTLSError(tc, err)
	}
	state := tc.ConnectionState()
	if state.Version != tls.VersionTLS13 || (state.NegotiatedProtocol != ALPNTLSStream && state.NegotiatedProtocol != ALPNTLSStreamAESGCM) {
		return nil, closeTLSError(tc, errors.New("cdt: TLS 1.3 and the cdt/1 ALPN are required"))
	}
	c := tlsStream{tc}
	set, err := tlsClientProof(c, &state, set, client)
	if err != nil {
		return nil, closeTLSError(tc, err)
	}
	c2s, s2c, err := exchangeSet(c, set, client)
	if err != nil {
		return nil, closeTLSError(tc, err)
	}
	enc, err := tlsStreamCodec(c2s, s2c, client, state.NegotiatedProtocol)
	if err != nil {
		return nil, closeTLSError(tc, err)
	}
	if owned && !deadline.After(time.Now()) {
		return nil, closeTLSError(tc, errors.New("cdt: dedicated TLS setup deadline elapsed"))
	}
	if err := tc.SetDeadline(time.Time{}); err != nil {
		return nil, closeTLSError(tc, err)
	}
	return startSessionMode(c, enc, sh, owned), nil
}

func closeTLSError(tc *tls.Conn, err error) error {
	// A rejected peer need not receive a TLS close alert. Close the socket
	// directly so it cannot delay release of the pending-handshake slot.
	tc.NetConn().Close()
	return err
}

// tlsClientProof binds the client's shared-secret proof to a fresh TLS
// session; a proof copied from a different connection is not accepted.
// The underlying CDT key exchange remains intact and uses this same key.
func tlsClientProof(c Conn, state *tls.ConnectionState, set *SecretSet, client bool) (*SecretSet, error) {
	exporter, err := state.ExportKeyingMaterial("EXPORTER-CDT-client-auth-v1", []byte(state.NegotiatedProtocol), 32)
	if err != nil {
		return nil, err
	}
	var id [SecretIDLen]byte
	var secret []byte
	mac := func() []byte {
		m := hmac.New(sha256.New, secret)
		m.Write(id[:])
		m.Write(exporter)
		return m.Sum(nil)
	}
	if client {
		secret, id = set.Current()
		if len(secret) == 0 {
			return nil, errSecretEmpty
		}
		var p [SecretIDLen + sha256.Size]byte
		copy(p[:], id[:])
		copy(p[SecretIDLen:], mac())
		if err := writeRaw(c, p[:]); err != nil {
			return nil, err
		}
	} else {
		p, err := readRaw(c, SecretIDLen+sha256.Size)
		if err != nil {
			return nil, err
		}
		copy(id[:], p)
		var ok bool
		secret, ok = set.Lookup(id)
		if !ok || !hmac.Equal(p[SecretIDLen:], mac()) {
			return nil, errAuthTag
		}
	}
	// Freeze the negotiated rotation round for both phases of this setup.
	return &SecretSet{keys: [][]byte{secret}, ids: [][SecretIDLen]byte{id}}, nil
}
