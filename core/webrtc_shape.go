package cdt

import (
	"encoding/binary"
	"hash/crc32"
)

// This file gives the self-designed UDP transport the on-wire appearance of a
// WebRTC session: STUN for the handshake and RTP for media. The payload is
// always CDT ciphertext, so nothing here carries user data in the clear. The
// point is that a passive observer sees the packet shapes a browser produces
// during a video call instead of a private protocol with an opaque format.
const (
	// rtpHeaderLen matches a minimal RTP fixed header: version, payload type,
	// sequence, timestamp and synchronisation source.
	rtpHeaderLen = 12

	// rtpPTVideo is the dynamic payload type Chrome assigns to VP8. Dynamic
	// types in the 96..127 range are what real WebRTC media uses.
	rtpPTVideo = 96

	// rtpClockRate is the 90 kHz clock mandated for video RTP, so timestamps
	// advance the way a 30 fps stream would.
	rtpClockRate = 90000

	// stunHeaderLen is the fixed STUN message header: type, length, magic
	// cookie and a 96 bit transaction id.
	stunHeaderLen = 20

	// stunMagic is the cookie every STUN message carries.
	stunMagic = 0x2112A442

	// STUN message types used by ICE connectivity checks.
	stunBindingRequest  = 0x0001
	stunBindingResponse = 0x0101

	// stunAttrPayload is in the comprehension-optional range, which is where
	// extensions such as SOFTWARE and FINGERPRINT live. A receiver that does
	// not understand it must ignore it, exactly as a real STUN stack would.
	stunAttrPayload = 0x8023
)

// rtpWrap writes an RTP header followed by the payload and a short trailer,
// into dst which must have room for rtpHeaderLen+len(payload)+4 bytes.
func rtpWrap(dst, payload []byte, seq uint16, ssrc uint32, ts uint32) []byte {
	dst[0] = 0x80 // version 2, no padding, no extension, no CSRC count
	dst[1] = rtpPTVideo
	binary.BigEndian.PutUint16(dst[2:], seq)
	binary.BigEndian.PutUint32(dst[4:], ts)
	binary.BigEndian.PutUint32(dst[8:], ssrc)
	n := copy(dst[rtpHeaderLen:], payload)
	// Real SRTP appends an authentication tag. These four bytes play that role
	// on the wire; packet integrity is already covered by the CDT session AEAD.
	tag := crc32.ChecksumIEEE(payload)
	binary.BigEndian.PutUint32(dst[rtpHeaderLen+n:], tag)
	return dst[:rtpHeaderLen+n+4]
}

// rtpUnwrap validates the RTP shape and returns the CDT payload.
func rtpUnwrap(pkt []byte) ([]byte, uint16, uint32, bool) {
	if len(pkt) < rtpHeaderLen+4 {
		return nil, 0, 0, false
	}
	if pkt[0]&0xc0 != 0x80 {
		return nil, 0, 0, false
	}
	if pkt[1]&0x7f != rtpPTVideo {
		return nil, 0, 0, false
	}
	if pkt[0]&0x20 != 0 {
		return nil, 0, 0, false
	}
	seq := binary.BigEndian.Uint16(pkt[2:])
	ssrc := binary.BigEndian.Uint32(pkt[8:])
	body := pkt[rtpHeaderLen:]
	if len(body) < 4 {
		return nil, 0, 0, false
	}
	body = body[:len(body)-4]
	return body, seq, ssrc, true
}

// rtpTimestamp maps a packet counter onto the 90 kHz video clock so the
// timestamps in the header advance at a plausible rate.
func rtpTimestamp(seq uint32) uint32 {
	return seq * (rtpClockRate / 30)
}

// stunWrap builds a STUN binding message carrying the handshake payload in a
// comprehension-optional attribute.
func stunWrap(dst, payload []byte, msgType uint16, txid [12]byte) []byte {
	dst[0] = byte(msgType >> 8)
	dst[1] = byte(msgType)
	// Attribute: 2 byte type, 2 byte length, value padded to a 4 byte boundary.
	attrLen := len(payload)
	padded := (attrLen + 3) &^ 3
	msgLen := 4 + padded
	binary.BigEndian.PutUint16(dst[2:], uint16(msgLen))
	binary.BigEndian.PutUint32(dst[4:], stunMagic)
	copy(dst[8:20], txid[:])
	binary.BigEndian.PutUint16(dst[20:], stunAttrPayload)
	binary.BigEndian.PutUint16(dst[22:], uint16(attrLen))
	copy(dst[24:], payload)
	for i := 24 + attrLen; i < 24+padded; i++ {
		dst[i] = 0
	}
	return dst[:24+padded]
}

// stunUnwrap validates the STUN shape and extracts the handshake payload.
func stunUnwrap(pkt []byte) ([]byte, uint16, [12]byte, bool) {
	var txid [12]byte
	if len(pkt) < stunHeaderLen+4 {
		return nil, 0, txid, false
	}
	if binary.BigEndian.Uint32(pkt[4:]) != stunMagic {
		return nil, 0, txid, false
	}
	msgType := binary.BigEndian.Uint16(pkt[0:])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:]))
	if msgLen < 4 || stunHeaderLen+msgLen > len(pkt) {
		return nil, 0, txid, false
	}
	copy(txid[:], pkt[8:20])
	off := stunHeaderLen
	for off+4 <= stunHeaderLen+msgLen {
		atype := binary.BigEndian.Uint16(pkt[off:])
		alen := int(binary.BigEndian.Uint16(pkt[off+2:]))
		off += 4
		if off+alen > stunHeaderLen+msgLen {
			return nil, 0, txid, false
		}
		if atype == stunAttrPayload {
			out := make([]byte, alen)
			copy(out, pkt[off:off+alen])
			return out, msgType, txid, true
		}
		off += (alen + 3) &^ 3
	}
	return nil, 0, txid, false
}
