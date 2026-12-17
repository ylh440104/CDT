package cdt

import (
	"bufio"
	"crypto"
	"crypto/aes"
	gcipher "crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
	"time"
)

const (
	tlsRecHandshake = 22
	tlsRecAppData   = 23
	tlsRecCCS       = 20

	tlsHsClientHello   = 1
	tlsHsServerHello   = 2
	tlsHsEncExtensions = 8
	tlsHsCertificate   = 11
	tlsHsCertVerify    = 15
	tlsHsFinished      = 20

	tls13AES128 = 0x1301
	tls13AES256 = 0x1302
)

var errTLS13 = errors.New("cdt: tls13 handshake failed")

type keySet struct {
	key []byte
	iv  []byte
}

type chInfo struct {
	msg      []byte
	random   []byte
	session  []byte
	ciphers  []uint16
	keyShare []byte
	alpn     []string
	sigAlgs  []uint16
}

func hkdfExtract(h func() hash.Hash, salt, ikm []byte) []byte {
	m := hmac.New(h, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

func hkdfExpandOnly(h func() hash.Hash, prk, info []byte, n int) []byte {
	out := make([]byte, 0, n)
	var prev []byte
	for i := byte(1); len(out) < n; i++ {
		mm := hmac.New(h, prk)
		mm.Write(prev)
		mm.Write(info)
		mm.Write([]byte{i})
		prev = mm.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func labelHeader(n int, label string, ctx []byte) []byte {
	full := "tls13 " + label
	hdr := make([]byte, 0, 4+len(full)+len(ctx))
	hdr = append(hdr, byte(n>>8), byte(n), byte(len(full)))
	hdr = append(hdr, full...)
	hdr = append(hdr, byte(len(ctx)))
	hdr = append(hdr, ctx...)
	return hdr
}

func expandLabel(h func() hash.Hash, secret []byte, label string, ctx []byte, n int) []byte {
	return hkdfExpandOnly(h, secret, labelHeader(n, label, ctx), n)
}

func deriveSecret(h func() hash.Hash, secret []byte, label string, transcript []byte) []byte {
	return expandLabel(h, secret, label, transcript, h().Size())
}

func parseCH13(head []byte) (*chInfo, error) {
	if len(head) < 5 || head[0] != tlsRecHandshake {
		return nil, errTLS13
	}
	rl := int(head[3])<<8 | int(head[4])
	if len(head) < 5+rl || rl < 4 {
		return nil, errTLS13
	}
	hs := head[5 : 5+rl]
	if hs[0] != tlsHsClientHello {
		return nil, errTLS13
	}
	hl := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hl > len(hs) {
		return nil, errTLS13
	}
	msg := hs[:4+hl]
	body := msg[4:]
	if len(body) < 34 {
		return nil, errTLS13
	}
	info := &chInfo{msg: msg, random: body[2:34]}
	p := body[34:]
	sidLen := int(p[0])
	if len(p) < 1+sidLen+2 {
		return nil, errTLS13
	}
	info.session = p[1 : 1+sidLen]
	p = p[1+sidLen:]
	csLen := int(p[0])<<8 | int(p[1])
	if len(p) < 2+csLen {
		return nil, errTLS13
	}
	p = p[2:]
	for i := 0; i+1 < csLen; i += 2 {
		info.ciphers = append(info.ciphers, binary.BigEndian.Uint16(p[i:]))
	}
	p = p[csLen:]
	if len(p) < 1 {
		return nil, errTLS13
	}
	cmLen := int(p[0])
	if len(p) < 1+cmLen+2 {
		return nil, errTLS13
	}
	p = p[1+cmLen:]
	extLen := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if extLen > len(p) {
		return nil, errTLS13
	}
	p = p[:extLen]
	for len(p) >= 4 {
		et := binary.BigEndian.Uint16(p[0:])
		el := int(binary.BigEndian.Uint16(p[2:]))
		p = p[4:]
		if el > len(p) {
			break
		}
		data := p[:el]
		switch et {
		case 51:
			if len(data) >= 2 {
				total := int(binary.BigEndian.Uint16(data[0:]))
				q := data[2:]
				if total > len(q) {
					total = len(q)
				}
				q = q[:total]
				for len(q) >= 4 {
					group := binary.BigEndian.Uint16(q[0:])
					kl := int(binary.BigEndian.Uint16(q[2:]))
					if len(q) < 4+kl {
						break
					}
					if group == 29 {
						info.keyShare = q[4 : 4+kl]
						break
					}
					q = q[4+kl:]
				}
			}
		case 16:
			if len(data) >= 2 {
				ll := int(binary.BigEndian.Uint16(data[0:]))
				q := data[2:]
				if ll <= len(q) {
					for len(q) >= 1 {
						n := int(q[0])
						if 1+n > len(q) {
							break
						}
						info.alpn = append(info.alpn, string(q[1:1+n]))
						q = q[1+n:]
					}
				}
			}
		case 13:
			for i := 0; i+1 < len(data); i += 2 {
				info.sigAlgs = append(info.sigAlgs, binary.BigEndian.Uint16(data[i:]))
			}
		}
		p = p[el:]
	}
	if len(info.keyShare) != 32 {
		return nil, errTLS13
	}
	return info, nil
}

type tls13Conn struct {
	c      net.Conn
	br     *bufio.Reader
	readAE gcipher.AEAD
	readIV []byte
	readS  uint64
	wrAE   gcipher.AEAD
	wrIV   []byte
	wrS    uint64
	rbuf   []byte
	alpn   string
}

func (t *tls13Conn) NegotiatedProtocol() string {
	return t.alpn
}

func (t *tls13Conn) SetReadDeadline(tm time.Time) error {
	return t.c.SetReadDeadline(tm)
}

func (t *tls13Conn) SetDeadline(tm time.Time) error {
	return t.c.SetDeadline(tm)
}

func (t *tls13Conn) SetWriteDeadline(tm time.Time) error {
	return t.c.SetWriteDeadline(tm)
}

func (t *tls13Conn) LocalAddr() net.Addr  { return t.c.LocalAddr() }
func (t *tls13Conn) RemoteAddr() net.Addr { return t.c.RemoteAddr() }

func (t *tls13Conn) writeRecord(typ byte, payload []byte) error {
	for len(payload) > 0 {
		n := len(payload)
		if n > 16384 {
			n = 16384
		}
		if err := t.writeOneRecord(typ, payload[:n]); err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

func (t *tls13Conn) writeOneRecord(typ byte, payload []byte) error {
	if t.wrAE == nil {
		hdr := []byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
		_, err := t.c.Write(append(hdr, payload...))
		return err
	}
	inner := append(append([]byte{}, payload...), typ)
	nonce := nonceFor(t.wrIV, t.wrS)
	t.wrS++
	clen := len(inner) + 16
	hdr := []byte{tlsRecAppData, 3, 3, byte(clen >> 8), byte(clen)}
	ct := t.wrAE.Seal(nil, nonce, inner, hdr)
	buf := append(hdr, ct...)
	_, err := t.c.Write(buf)
	return err
}

func nonceFor(iv []byte, seq uint64) []byte {
	n := make([]byte, len(iv))
	copy(n, iv)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := 0; i < 8; i++ {
		n[len(n)-8+i] ^= s[i]
	}
	return n
}

func (t *tls13Conn) readRecord() (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(t.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	l := int(hdr[3])<<8 | int(hdr[4])
	body := make([]byte, l)
	if _, err := io.ReadFull(t.br, body); err != nil {
		return 0, nil, err
	}
	if hdr[0] == tlsRecAppData && t.readAE != nil {
		nonce := nonceFor(t.readIV, t.readS)
		t.readS++
		pt, err := t.readAE.Open(nil, nonce, body, hdr[:])
		if err != nil {
			return 0, nil, err
		}
		for i := len(pt) - 1; i >= 0; i-- {
			if pt[i] != 0 {
				return pt[i], pt[:i], nil
			}
		}
		return 0, nil, errTLS13
	}
	return hdr[0], body, nil
}

func (t *tls13Conn) Read(p []byte) (int, error) {
	for len(t.rbuf) == 0 {
		typ, pt, err := t.readRecord()
		if err != nil {
			return 0, err
		}
		switch typ {
		case tlsRecAppData:
			t.rbuf = pt
		case tlsRecHandshake:
			continue
		case tlsRecCCS:
			continue
		default:
			continue
		}
	}
	n := copy(p, t.rbuf)
	t.rbuf = t.rbuf[n:]
	return n, nil
}

func (t *tls13Conn) Write(p []byte) (int, error) {
	if err := t.writeRecord(tlsRecAppData, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *tls13Conn) Close() error {
	return t.c.Close()
}

func hsHeader(typ byte, body []byte, out *[]byte) {
	h := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	*out = append(*out, h...)
	*out = append(*out, body...)
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func ecdhCurve() ecdh.Curve { return ecdh.X25519() }

type suite struct {
	cipher uint16
	hash   func() hash.Hash
	keyLen int
}

func pickSuite(ciphers []uint16) suite {
	// Follow the server preference a stock nginx/OpenSSL deploys: AES-128-GCM
	// comes first, AES-256-GCM second. Picking 256 by default here made the
	// ServerHello stand out from the profile it is meant to look like.
	for _, want := range []uint16{uint16(tls13AES128), uint16(tls13AES256)} {
		for _, c := range ciphers {
			if c != want {
				continue
			}
			if want == uint16(tls13AES128) {
				return suite{cipher: want, hash: sha256.New, keyLen: 16}
			}
			return suite{cipher: want, hash: sha512.New384, keyLen: 32}
		}
	}
	return suite{cipher: uint16(tls13AES128), hash: sha256.New, keyLen: 16}
}

func emptyHash(h func() hash.Hash) []byte {
	return h().Sum(nil)
}

func buildServerHello(sid, srvPub []byte, ciphers []uint16) []byte {
	var body []byte
	body = append(body, 3, 3)
	rnd := make([]byte, 32)
	rand.Read(rnd)
	body = append(body, rnd...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	cs := pickSuite(ciphers).cipher
	body = append(body, byte(cs>>8), byte(cs&0xff))
	body = append(body, 0)
	var exts []byte
	// OpenSSL 3.x and nginx emit supported_versions before key_share in
	// ServerHello. The order is visible in the TLS 1.3 plaintext handshake.
	exts = append(exts, 0, 43, 0, 2, 3, 4)
	exts = append(exts, 0, 51, 0, 36, 0, 29, 0, 32)
	exts = append(exts, srvPub...)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	var sh []byte
	hsHeader(tlsHsServerHello, body, &sh)
	return sh
}

func HandshakeTLS13(c net.Conn, head []byte, cert tls.Certificate, wantALPN []string) (*tls13Conn, error) {
	info, err := parseCH13(head)
	if err != nil {
		return nil, err
	}
	alpn := ""
	for _, p := range wantALPN {
		for _, o := range info.alpn {
			if p == o {
				alpn = p
				break
			}
		}
		if alpn != "" {
			break
		}
	}
	curve := ecdhCurve()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	peerPub, err := curve.NewPublicKey(info.keyShare)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	srvPub := priv.PublicKey().Bytes()

	su := pickSuite(info.ciphers)
	sh := buildServerHello(info.session, srvPub, info.ciphers)

	t := &tls13Conn{c: c, br: bufio.NewReaderSize(c, 64*1024), alpn: alpn}
	if err := t.writeRecord(tlsRecHandshake, sh); err != nil {
		return nil, err
	}

	th := su.hash()
	th.Write(info.msg)
	th.Write(sh)
	chsHash := th.Sum(nil)

	early := hkdfExtract(su.hash, nil, make([]byte, su.hash().Size()))
	derived := deriveSecret(su.hash, early, "derived", emptyHash(su.hash))
	hsSecret := hkdfExtract(su.hash, derived, shared)
	cHs := deriveSecret(su.hash, hsSecret, "c hs traffic", chsHash)
	sHs := deriveSecret(su.hash, hsSecret, "s hs traffic", chsHash)

	sKey := expandLabel(su.hash, sHs, "key", nil, su.keyLen)
	sIV := expandLabel(su.hash, sHs, "iv", nil, 12)
	cKey := expandLabel(su.hash, cHs, "key", nil, su.keyLen)
	cIV := expandLabel(su.hash, cHs, "iv", nil, 12)
	if t.wrAE, err = newGCM(sKey); err != nil {
		return nil, err
	}
	t.wrIV = sIV
	if t.readAE, err = newGCM(cKey); err != nil {
		return nil, err
	}
	t.readIV = cIV

	var eeExts []byte
	if alpn != "" {
		name := []byte(alpn)
		body := []byte{byte((1 + len(name)) >> 8), byte(1 + len(name)), byte(len(name))}
		body = append(body, name...)
		eeExts = append(eeExts, 0, 16, byte(len(body)>>8), byte(len(body)))
		eeExts = append(eeExts, body...)
	}
	var eeBody []byte
	eeBody = append(eeBody, byte(len(eeExts)>>8), byte(len(eeExts)))
	eeBody = append(eeBody, eeExts...)
	var ee []byte
	hsHeader(tlsHsEncExtensions, eeBody, &ee)
	if err := t.writeRecord(tlsRecHandshake, ee); err != nil {
		return nil, err
	}
	th.Write(ee)

	var certBody []byte
	certBody = append(certBody, 0)
	var list []byte
	for _, raw := range cert.Certificate {
		list = append(list, byte(len(raw)>>16), byte(len(raw)>>8), byte(len(raw)))
		list = append(list, raw...)
		list = append(list, 0, 0)
	}
	certBody = append(certBody, byte(len(list)>>16), byte(len(list)>>8), byte(len(list)))
	certBody = append(certBody, list...)
	var cm []byte
	hsHeader(tlsHsCertificate, certBody, &cm)
	if err := t.writeRecord(tlsRecHandshake, cm); err != nil {
		return nil, err
	}
	th.Write(cm)

	certHash := th.Sum(nil)
	scheme, sig, err := signCertVerify(cert, certHash)
	if err != nil {
		return nil, err
	}
	var cvBody []byte
	cvBody = append(cvBody, byte(scheme>>8), byte(scheme))
	cvBody = append(cvBody, byte(len(sig)>>8), byte(len(sig)))
	cvBody = append(cvBody, sig...)
	var cv []byte
	hsHeader(tlsHsCertVerify, cvBody, &cv)
	if err := t.writeRecord(tlsRecHandshake, cv); err != nil {
		return nil, err
	}
	th.Write(cv)

	finHash := th.Sum(nil)
	finishedKey := expandLabel(su.hash, sHs, "finished", nil, su.hash().Size())
	verify := hmacWith(su.hash, finishedKey, finHash)
	var fin []byte
	hsHeader(tlsHsFinished, verify, &fin)
	if err := t.writeRecord(tlsRecHandshake, fin); err != nil {
		return nil, err
	}
	th.Write(fin)
	appHash := th.Sum(nil)

	master := hkdfExtract(su.hash, deriveSecret(su.hash, hsSecret, "derived", emptyHash(su.hash)), make([]byte, su.hash().Size()))
	cAp := deriveSecret(su.hash, master, "c ap traffic", appHash)
	sAp := deriveSecret(su.hash, master, "s ap traffic", appHash)

	cFinKey := expandLabel(su.hash, cHs, "finished", nil, su.hash().Size())
	want := hmacWith(su.hash, cFinKey, appHash)
	got, err := t.readHandshakeMsg()
	if err != nil {
		return nil, err
	}
	if len(got) < 4 || got[0] != tlsHsFinished {
		return nil, errTLS13
	}
	if !equalBytes(got[4:], want) {
		return nil, errTLS13
	}

	if t.wrAE, err = newGCM(expandLabel(su.hash, sAp, "key", nil, su.keyLen)); err != nil {
		return nil, err
	}
	t.wrIV = expandLabel(su.hash, sAp, "iv", nil, 12)
	t.wrS = 0
	if t.readAE, err = newGCM(expandLabel(su.hash, cAp, "key", nil, su.keyLen)); err != nil {
		return nil, err
	}
	t.readIV = expandLabel(su.hash, cAp, "iv", nil, 12)
	t.readS = 0
	return t, nil
}

func (t *tls13Conn) readHandshakeMsg() ([]byte, error) {
	var out []byte
	for len(out) < 4 {
		typ, pt, err := t.readRecord()
		if err != nil {
			return nil, err
		}
		if typ == tlsRecCCS {
			continue
		}
		if typ != tlsRecHandshake {
			continue
		}
		out = append(out, pt...)
	}
	l := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
	for len(out) < 4+l {
		typ, pt, err := t.readRecord()
		if err != nil {
			return nil, err
		}
		if typ == tlsRecCCS {
			continue
		}
		if typ != tlsRecHandshake {
			continue
		}
		out = append(out, pt...)
	}
	return out[:4+l], nil
}

func newGCM(key []byte) (gcipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return gcipher.NewGCM(b)
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func signCertVerify(cert tls.Certificate, transcript []byte) (uint16, []byte, error) {
	signed := make([]byte, 64)
	for i := range signed {
		signed[i] = 0x20
	}
	signed = append(signed, []byte("TLS 1.3, server CertificateVerify")...)
	signed = append(signed, 0)
	signed = append(signed, transcript...)
	digest := sha256Sum(signed)
	switch priv := cert.PrivateKey.(type) {
	case *rsa.PrivateKey:
		sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA256,
		})
		return 0x0804, sig, err
	case *ecdsa.PrivateKey:
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
		return 0x0403, sig, err
	}
	return 0, nil, errTLS13
}

func hmacWith(h func() hash.Hash, key, data []byte) []byte {
	m := hmac.New(h, key)
	m.Write(data)
	return m.Sum(nil)
}
