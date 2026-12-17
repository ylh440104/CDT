package cdt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const tokenSkew = 300

func sign(secret []byte, ts int64, nonce string) string {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%d:%s", ts, nonce)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func NewNonce() string {
	var b [9]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func MakeToken(secret []byte) string {
	ts := time.Now().Unix()
	nonce := NewNonce()
	return strconv.FormatInt(ts, 10) + "." + nonce + "." + sign(secret, ts, nonce)
}

// MakeTokenSet and CheckAndMarkTokenSet are the rotation-aware variants.
func MakeTokenSet(set *SecretSet) string {
	secret, _ := set.Current()
	return MakeToken(secret)
}

func CheckAndMarkTokenSet(set *SecretSet, tok, ip string) bool {
	for _, secret := range set.Keys() {
		if CheckToken(secret, tok) {
			return tokGuard.firstUse(tok + "|" + ip)
		}
	}
	return false
}

func CheckToken(secret []byte, tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	if d := time.Now().Unix() - ts; d > tokenSkew || d < -tokenSkew {
		return false
	}
	return hmac.Equal([]byte(sign(secret, ts, parts[1])), []byte(parts[2]))
}
