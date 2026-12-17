package main

import (
	"sync"
)

type ipLimiter struct {
	mu  sync.Mutex
	m   map[string]int
	max int
}

func newIPLimiter(max int) *ipLimiter {
	return &ipLimiter{m: make(map[string]int), max: max}
}

func (l *ipLimiter) acquire(ip string) bool {
	if l.max <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m[ip] >= l.max {
		return false
	}
	l.m[ip]++
	return true
}

func (l *ipLimiter) release(ip string) {
	if l.max <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m[ip] <= 1 {
		delete(l.m, ip)
		return
	}
	l.m[ip]--
}
