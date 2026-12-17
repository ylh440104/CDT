package cdt

import (
	"crypto/ecdh"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"time"
)

// ProbeUDP2 reports whether the server answers a WebRTC-shaped handshake within
// the timeout. It performs only the STUN exchange and never finishes the key
// agreement, so it costs a single round trip and leaves nothing behind. Mobile
// networks commonly drop outbound UDP to non-standard ports; callers use this to
// pick a transport that actually works instead of failing on every dial.
func ProbeUDP2(addr, secret string, timeout time.Duration) error {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	c, err := net.DialUDP("udp", nil, a)
	if err != nil {
		return err
	}
	defer c.Close()

	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(crand.Reader)
	if err != nil {
		return err
	}
	myPub := priv.PublicKey().Bytes()

	id := rand.Uint32()
	if id == 0 {
		id = 1
	}
	hs := make([]byte, 4+u2PubLen+u2MacLen)
	binary.BigEndian.PutUint32(hs[0:], id)
	copy(hs[4:], myPub)
	copy(hs[4+u2PubLen:], u2mac([]byte(secret), myPub, nil))

	var txid [12]byte
	if _, err := crand.Read(txid[:]); err != nil {
		return err
	}
	msg := make([]byte, stunHeaderLen+4+len(hs)+8)
	msg = stunWrap(msg, hs, stunBindingRequest, txid)

	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := c.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return fmt.Errorf("cdt: udp2 unreachable: %w", err)
	}
	body, msgType, gotTxid, ok := stunUnwrap(buf[:n])
	if !ok || msgType != stunBindingResponse || gotTxid != txid {
		return errors.New("cdt: unexpected udp2 reply")
	}
	if len(body) < 4+u2PubLen+u2MacLen {
		return errors.New("cdt: short udp2 reply")
	}
	if binary.BigEndian.Uint32(body[0:]) != id {
		return errors.New("cdt: udp2 reply id mismatch")
	}
	return nil
}
