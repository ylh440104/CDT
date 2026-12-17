package cdt

import (
	"encoding/binary"
	"testing"
)

func TestRTPShapeIsValidVideo(t *testing.T) {
	payload := []byte("ciphertext-that-stands-in-for-a-cdt-frame")
	buf := make([]byte, rtpHeaderLen+len(payload)+4)
	out := rtpWrap(buf, payload, 1234, 0xdeadbeef, rtpTimestamp(1234))

	if out[0] != 0x80 {
		t.Fatalf("RTP version bits wrong: 0x%02x", out[0])
	}
	if out[1]&0x7f != rtpPTVideo {
		t.Fatalf("payload type must be a dynamic video type, got %d", out[1]&0x7f)
	}
	if got := binary.BigEndian.Uint16(out[2:]); got != 1234 {
		t.Fatalf("sequence mismatch: %d", got)
	}
	if got := binary.BigEndian.Uint32(out[4:]); got != rtpTimestamp(1234) {
		t.Fatalf("timestamp mismatch: %d", got)
	}
	if got := binary.BigEndian.Uint32(out[8:]); got != 0xdeadbeef {
		t.Fatalf("ssrc mismatch: %x", got)
	}

	body, seq, ssrc, ok := rtpUnwrap(out)
	if !ok {
		t.Fatal("wrapped packet failed to unwrap")
	}
	if string(body) != string(payload) {
		t.Fatal("payload changed across wrap and unwrap")
	}
	if seq != 1234 || ssrc != 0xdeadbeef {
		t.Fatalf("header fields lost: seq=%d ssrc=%x", seq, ssrc)
	}
}

func TestRTPRejectsForeignTraffic(t *testing.T) {
	cases := map[string][]byte{
		"too short":   {0x80, 0x60, 0x00},
		"bad version": {0x40, 0x60, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
		"bad pt":      {0x80, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
	}
	for name, pkt := range cases {
		if _, _, _, ok := rtpUnwrap(pkt); ok {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestSTUNShapeIsValidBinding(t *testing.T) {
	hs := make([]byte, 4+u2PubLen+u2MacLen)
	binary.BigEndian.PutUint32(hs, 0x11223344)
	for i := 4; i < len(hs); i++ {
		hs[i] = byte(i)
	}
	txid := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	buf := make([]byte, stunHeaderLen+4+len(hs)+8)
	out := stunWrap(buf, hs, stunBindingRequest, txid)

	if got := binary.BigEndian.Uint16(out[0:]); got != stunBindingRequest {
		t.Fatalf("message type wrong: 0x%04x", got)
	}
	if got := binary.BigEndian.Uint32(out[4:]); got != stunMagic {
		t.Fatalf("magic cookie wrong: 0x%08x", got)
	}
	if msgLen := int(binary.BigEndian.Uint16(out[2:])); stunHeaderLen+msgLen != len(out) {
		t.Fatalf("declared length %d does not match frame %d", msgLen, len(out))
	}

	body, msgType, gotTxid, ok := stunUnwrap(out)
	if !ok || msgType != stunBindingRequest || gotTxid != txid {
		t.Fatalf("stun frame did not round trip: ok=%v type=%x txid=%x", ok, msgType, gotTxid)
	}
	if string(body) != string(hs) {
		t.Fatal("handshake payload changed across wrap and unwrap")
	}
}

func TestSTUNRejectsNonSTUN(t *testing.T) {
	pkt := make([]byte, 64)
	binary.BigEndian.PutUint16(pkt[0:], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:], 44)
	if _, _, _, ok := stunUnwrap(pkt); ok {
		t.Fatal("packet without the STUN magic cookie must be rejected")
	}
}

func TestRTPTimestampAdvancesLikeVideo(t *testing.T) {
	first := rtpTimestamp(1)
	second := rtpTimestamp(2)
	if delta := second - first; delta != rtpClockRate/30 {
		t.Fatalf("per packet clock step %d does not match a 30 fps video stream", delta)
	}
}
