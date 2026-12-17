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

const ALPNH3 = "h3"

func DeriveALPN(secret []byte) string {
	return "h3-" + deriveToken(secret, "alpn")
}
