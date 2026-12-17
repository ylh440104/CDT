package cdt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// SecretIDLen is the number of bytes that identify a secret in the handshake.
const SecretIDLen = 4

// SecretID derives the wire identifier of a secret. It is a keyed hash, so it
// does not reveal the secret and cannot be computed without it.
func SecretID(secret []byte) [SecretIDLen]byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cdt-secret-id-v1"))
	var id [SecretIDLen]byte
	copy(id[:], m.Sum(nil))
	return id
}

// SecretSet holds the active secret followed by any still-accepted older ones.
// Rotation works with zero downtime: the server accepts both while clients move
// to the new secret, then the old entry is dropped.
type SecretSet struct {
	keys   [][]byte
	ids    [][SecretIDLen]byte
	rotate *rotation
}

// NewSecretSet builds a set from secrets in priority order (newest first).
func NewSecretSet(keys ...[]byte) (*SecretSet, error) {
	s := &SecretSet{}
	for _, k := range keys {
		k = []byte(strings.TrimSpace(string(k)))
		if len(k) == 0 {
			continue
		}
		if len(k) < 16 {
			return nil, errSecretShort
		}
		s.keys = append(s.keys, k)
		s.ids = append(s.ids, SecretID(k))
	}
	if len(s.keys) == 0 {
		return nil, errSecretEmpty
	}
	return s, nil
}

// Len reports how many secrets are accepted.
func (s *SecretSet) Len() int {
	if s == nil {
		return 0
	}
	if s.rotate != nil {
		keys, _, _ := s.rotate.snapshot(s.rotate.now())
		return len(keys)
	}
	return len(s.keys)
}

// Current returns the newest secret and its id.
func (s *SecretSet) Current() ([]byte, [SecretIDLen]byte) {
	if s == nil {
		return nil, [SecretIDLen]byte{}
	}
	if s.rotate != nil {
		keys, ids, cur := s.rotate.snapshot(s.rotate.now())
		if len(keys) == 0 {
			return nil, [SecretIDLen]byte{}
		}
		return keys[cur], ids[cur]
	}
	if len(s.keys) == 0 {
		return nil, [SecretIDLen]byte{}
	}
	return s.keys[0], s.ids[0]
}

// Lookup resolves an id to its secret.
func (s *SecretSet) Lookup(id [SecretIDLen]byte) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	if s.rotate != nil {
		keys, ids, _ := s.rotate.snapshot(s.rotate.now())
		for i := range ids {
			if ids[i] == id {
				return keys[i], true
			}
		}
		return nil, false
	}
	for i := range s.ids {
		if s.ids[i] == id {
			return s.keys[i], true
		}
	}
	return nil, false
}

// Keys returns all accepted secrets, newest first.
func (s *SecretSet) Keys() [][]byte {
	if s == nil {
		return nil
	}
	if s.rotate != nil {
		keys, _, _ := s.rotate.snapshot(s.rotate.now())
		return keys
	}
	return s.keys
}

// GenerateSecret returns a fresh 32-byte secret as lowercase hex.
func GenerateSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

var (
	errSecretShort = errors.New("cdt: secret must be at least 16 bytes")
	errSecretEmpty = errors.New("cdt: no secret configured")
)
