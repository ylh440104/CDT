package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sync"

	utls "github.com/refraction-networking/utls"
)

type scopedSessionCache struct {
	mu       sync.Mutex
	inner    utls.ClientSessionCache
	cfgScope string
	sniScope string
}

func newScopedSessionCache() *scopedSessionCache {
	return &scopedSessionCache{inner: utls.NewLRUClientSessionCache(128)}
}

func (c *scopedSessionCache) For(echConfig, sni string) *scopedSessionCache {
	sum := sha256.Sum256([]byte(echConfig))
	return &scopedSessionCache{inner: c.inner, cfgScope: hex.EncodeToString(sum[:]), sniScope: sni}
}

func (c *scopedSessionCache) cacheKey(key string) string {
	c.mu.Lock()
	scope := c.cfgScope + ":" + c.sniScope
	c.mu.Unlock()
	return scope + ":" + base64.RawURLEncoding.EncodeToString([]byte(key))
}

func (c *scopedSessionCache) Get(key string) (*utls.ClientSessionState, bool) {
	return c.inner.Get(c.cacheKey(key))
}

func (c *scopedSessionCache) Put(key string, state *utls.ClientSessionState) {
	c.inner.Put(c.cacheKey(key), state)
}
