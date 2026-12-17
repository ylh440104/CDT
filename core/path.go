package cdt

import (
	"encoding/base32"
	"strings"
)

func deriveToken(secret []byte, kind string) string {
	m := hmacSHA256(secret, []byte("cdt-path-v1:"+kind))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m)
	return strings.ToLower(enc[:12])
}

func DeriveFLVPath(secret []byte) string {
	return "/live/" + deriveToken(secret, "flv") + ".flv"
}

func DeriveWSPath(secret []byte) string {
	return "/api/v1/" + deriveToken(secret, "ws")
}

func DeriveH2Path(secret []byte) string {
	return "/api/v1/" + deriveToken(secret, "h2") + ".m4s"
}

// ALPNH3 is the standard HTTP/3 protocol identifier. A derived ALPN such as
// "h3-<token>" is a globally unique string that identifies this deployment to
// any passive observer, and because QUIC encrypts the Initial packets with a
// salt fixed by RFC 9001, that string is readable on the wire. Advertising the
// standard identifier instead keeps the handshake indistinguishable from
// ordinary HTTP/3 traffic.
const ALPNH3 = "h3"

// DeriveALPN is retained for compatibility with peers built before the switch to
// the standard identifier.
func DeriveALPN(secret []byte) string {
	return "h3-" + deriveToken(secret, "alpn")
}
