package main

import (
	"net"
	"sync"
	"time"
)

// sniSplitConn fragments the first write (the TLS ClientHello) so a single
// packet no longer carries the whole handshake. On-path filters that only
// inspect one packet lose the SNI; endpoints still reassemble normally.
//
// disorder sends the tail first. That defeats naive single-packet parsers but
// costs a retransmission on stacks that do not queue out-of-order data, so it
// is opt-in.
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
