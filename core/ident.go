package cdt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

const (
	sidLen     = 32
	sidBucket  = 120
	sidSkewMax = 1
)

func sidMAC(secret, nonce []byte, sni string, bucket int64) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(nonce)
	m.Write([]byte(sni))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(bucket))
	m.Write(b[:])
	return m.Sum(nil)[:24]
}

func MakeSID(secret []byte, sni string) []byte {
	sid := make([]byte, sidLen)
	rand.Read(sid[:8])
	copy(sid[8:], sidMAC(secret, sid[:8], sni, time.Now().Unix()/sidBucket))
	return sid
}

// MakeSIDSet signs a session id with the newest secret in the set.
func MakeSIDSet(set *SecretSet, sni string) []byte {
	secret, _ := set.Current()
	if len(secret) == 0 {
		return make([]byte, sidLen)
	}
	return MakeSID(secret, sni)
}

func CheckSID(secret []byte, sni string, sid []byte) bool {
	if len(sid) != sidLen {
		return false
	}
	now := time.Now().Unix() / sidBucket
	for d := int64(-sidSkewMax); d <= sidSkewMax; d++ {
		if hmac.Equal(sid[8:], sidMAC(secret, sid[:8], sni, now+d)) {
			return true
		}
	}
	return false
}
