package cdt

import (
	"encoding/binary"
	"hash/crc32"
)

const (
	rtpHeaderLen = 12

	rtpPTVideo = 96

	rtpClockRate = 90000

	stunHeaderLen = 20

	stunMagic = 0x2112A442

	stunBindingRequest  = 0x0001
	stunBindingResponse = 0x0101

	stunAttrPayload = 0x8023
)

func rtpWrap(dst, payload []byte, seq uint16, ssrc uint32, ts uint32) []byte {
	dst[0] = 0x80
	dst[1] = rtpPTVideo
	binary.BigEndian.PutUint16(dst[2:], seq)
	binary.BigEndian.PutUint32(dst[4:], ts)
	binary.BigEndian.PutUint32(dst[8:], ssrc)
	n := copy(dst[rtpHeaderLen:], payload)

	tag := crc32.ChecksumIEEE(payload)
	binary.BigEndian.PutUint32(dst[rtpHeaderLen+n:], tag)
	return dst[:rtpHeaderLen+n+4]
}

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

func rtpTimestamp(seq uint32) uint32 {
	return seq * (rtpClockRate / 30)
}

func stunWrap(dst, payload []byte, msgType uint16, txid [12]byte) []byte {
	dst[0] = byte(msgType >> 8)
	dst[1] = byte(msgType)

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
