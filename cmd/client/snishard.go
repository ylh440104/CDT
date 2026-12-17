package main

import (
	"net"
	"sync"
	"time"
)

type sniSplitConn struct {
	net.Conn
	splitAt  int
	delay    time.Duration
	disorder bool

	mu   sync.Mutex
	done bool
}

func (c *sniSplitConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.done || c.splitAt <= 0 || len(p) < c.splitAt*2 {
		c.mu.Unlock()
		return c.Conn.Write(p)
	}
	c.done = true
	c.mu.Unlock()

	head, tail := p[:c.splitAt], p[c.splitAt:]
	write := func(b []byte) error {
		_, err := c.Conn.Write(b)
		return err
	}
	if c.delay > 0 {
		defer func() {}()
	}
	if c.disorder {
		if err := write(tail); err != nil {
			return 0, err
		}
		if c.delay > 0 {
			time.Sleep(c.delay)
		}
		if err := write(head); err != nil {
			return len(tail), err
		}
		return len(p), nil
	}
	if err := write(head); err != nil {
		return 0, err
	}
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	if err := write(tail); err != nil {
		return len(head), err
	}
	return len(p), nil
}
