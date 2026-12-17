package cdt

import (
	"encoding/binary"
	"os"
	"testing"
	"time"
)

func TestUDP2HandshakeRequiresSecret(t *testing.T) {
	if os.Getenv("CDT_UDP2") == "" {
		t.Skip("set CDT_UDP2=1 to run")
	}
	l, err := ListenUDP2("127.0.0.1:0", 50, []byte("right-secret"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	done := make(chan error, 1)
	go func() {
		c, aerr := l.Accept()
		if aerr != nil {
			done <- nil
			return
		}
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		c.Read(buf)
		done <- nil
	}()

	if c, derr := DialUDP2(l.Addr().String(), "wrong-secret", 50, 0); derr == nil {
		c.Close()
		t.Fatal("handshake succeeded with wrong secret")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func TestUDP2HeaderIsEncrypted(t *testing.T) {
	tx := u2dirKey([]byte("s"), []byte("shared-32-bytes-padding-padding!"), "c2s")
	rx := u2dirKey([]byte("s"), []byte("shared-32-bytes-padding-padding!"), "s2c")
	if string(tx) == string(rx) {
		t.Fatal("direction keys must differ")
	}

	u := &u2conn{txKey: tx, rxKey: rx}
	pkt := make([]byte, u2Hdr)
	u2hdr(pkt, u2Data, 0x11223344, 7, 9, 0xff)
	if pkt[0] != u2Data {
		t.Fatalf("precondition: typ should be clear before sealing, got %d", pkt[0])
	}
	u.sealHdr(pkt)
	if pkt[0] == u2Data {
		t.Fatal("typ byte still readable after sealing")
	}
	if binary.BigEndian.Uint64(pkt[13:]) == 0xff {
		t.Fatal("sack bits still readable after sealing")
	}
	if binary.BigEndian.Uint32(pkt[1:]) != 0x11223344 {
		t.Fatal("conn id must stay clear for demux")
	}

	peer := &u2conn{txKey: rx, rxKey: tx}
	peer.openHdr(pkt)
	if pkt[0] != u2Data {
		t.Fatalf("peer failed to recover typ: %d", pkt[0])
	}
	if binary.BigEndian.Uint64(pkt[13:]) != 0xff {
		t.Fatalf("peer failed to recover sack bits: %d", binary.BigEndian.Uint64(pkt[13:]))
	}
	if binary.BigEndian.Uint32(pkt[9:]) != 9 {
		t.Fatalf("peer failed to recover ack: %d", binary.BigEndian.Uint32(pkt[9:]))
	}
}
