package cdt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
)

// Encrypted Client Hello support.
//
// The server side uses crypto/tls, which accepts a marshalled ECHConfig plus
// the matching X25519 private key. The client side uses uTLS, which accepts a
// serialised ECHConfigList. This file only builds and parses those byte
// strings; the actual HPKE sealing and opening happen inside the TLS stacks.
//
// Layout follows draft-ietf-tls-esni-18 as implemented by crypto/tls:
//
//	ECHConfig {
//	    uint16 version;            // 0xfe0d
//	    uint16 length;             // length of the remainder
//	    uint8  config_id;
//	    uint16 kem_id;             // 0x0020 DHKEM(X25519, HKDF-SHA256)
//	    opaque public_key<0..2^16-1>;
//	    CipherSuite cipher_suites<4..2^16-2>;  // {uint16 kdf, uint16 aead}
//	    uint8  maximum_name_length;
//	    opaque public_name<1..255>;
//	    Extension extensions<0..2^16-1>;
//	}
const (
	echVersion       = 0xfe0d
	echKEMX25519     = 0x0020
	echKDFHKDF       = 0x0001
	echAEADAESGCM256 = 0x0001
	echAEADChaCha20  = 0x0002
)

// ECHKey is a generated server key together with the config clients need.
type ECHKey struct {
	// Config is a single marshalled ECHConfig, for crypto/tls.
	Config []byte
	// List is the same config wrapped as an ECHConfigList, for uTLS.
	List []byte
	// PrivateKey is the raw 32-byte X25519 private key.
	PrivateKey []byte
	// PublicName is the outer SNI that observers will see.
	PublicName string
}

// GenerateECHKey builds a fresh X25519 key and the matching config.
func GenerateECHKey(publicName string, maxNameLen int) (*ECHKey, error) {
	if publicName == "" {
		return nil, errECHPublicName
	}
	if maxNameLen <= 0 || maxNameLen > 255 {
		maxNameLen = 64
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	if len(pub) != 32 {
		return nil, errECHKeySize
	}

	var content bytes.Buffer
	content.WriteByte(0x01) // config_id
	writeUint16(&content, echKEMX25519)
	writeUint16(&content, uint16(len(pub)))
	content.Write(pub)

	suites := []uint16{echKDFHKDF, echAEADAESGCM256, echKDFHKDF, echAEADChaCha20}
	writeUint16(&content, uint16(len(suites)*2))
	for _, s := range suites {
		writeUint16(&content, s)
	}
	content.WriteByte(byte(maxNameLen))
	if len(publicName) > 255 {
		return nil, errECHPublicName
	}
	content.WriteByte(byte(len(publicName)))
	content.WriteString(publicName)
	writeUint16(&content, 0) // no extensions

	var cfg bytes.Buffer
	writeUint16(&cfg, echVersion)
	writeUint16(&cfg, uint16(content.Len()))
	cfg.Write(content.Bytes())
	config := cfg.Bytes()

	var list bytes.Buffer
	writeUint16(&list, uint16(len(config)))
	list.Write(config)

	return &ECHKey{
		Config:     config,
		List:       list.Bytes(),
		PrivateKey: priv.Bytes(),
		PublicName: publicName,
	}, nil
}

func writeUint16(b *bytes.Buffer, v uint16) {
	b.WriteByte(byte(v >> 8))
	b.WriteByte(byte(v))
}

// ECHConfigFromList extracts the first config from a serialised ECHConfigList.
func ECHConfigFromList(list []byte) ([]byte, error) {
	if len(list) < 2 {
		return nil, errECHListShort
	}
	n := int(list[0])<<8 | int(list[1])
	if n == 0 || 2+n > len(list) {
		return nil, errECHListShort
	}
	return list[2 : 2+n], nil
}

// ECHListFromConfig wraps a single config as an ECHConfigList.
func ECHListFromConfig(config []byte) []byte {
	var b bytes.Buffer
	writeUint16(&b, uint16(len(config)))
	b.Write(config)
	return b.Bytes()
}

// ParseECHConfig reports the public name and key material of a config, which is
// useful for logs and for checking that two peers agree.
func ParseECHConfig(config []byte) (publicName string, configID byte, pubKey []byte, err error) {
	if len(config) < 4 {
		return "", 0, nil, errECHListShort
	}
	if v := int(config[0])<<8 | int(config[1]); v != echVersion {
		return "", 0, nil, errECHVersion
	}
	n := int(config[2])<<8 | int(config[3])
	if 4+n > len(config) {
		return "", 0, nil, errECHListShort
	}
	c := config[4 : 4+n]
	if len(c) < 5 {
		return "", 0, nil, errECHListShort
	}
	configID = c[0]
	kem := int(c[1])<<8 | int(c[2])
	if kem != echKEMX25519 {
		return "", 0, nil, errECHKEM
	}
	plen := int(c[3])<<8 | int(c[4])
	if 5+plen > len(c) {
		return "", 0, nil, errECHListShort
	}
	pubKey = c[5 : 5+plen]
	rest := c[5+plen:]
	if len(rest) < 2 {
		return "", 0, nil, errECHListShort
	}
	slen := int(rest[0])<<8 | int(rest[1])
	if 2+slen+1 > len(rest) {
		return "", 0, nil, errECHListShort
	}
	rest = rest[2+slen:]
	if len(rest) < 1 {
		return "", 0, nil, errECHListShort
	}
	rest = rest[1:] // maximum_name_length
	if len(rest) < 1 {
		return "", 0, nil, errECHListShort
	}
	nlen := int(rest[0])
	if 1+nlen > len(rest) {
		return "", 0, nil, errECHListShort
	}
	return string(rest[1 : 1+nlen]), configID, pubKey, nil
}
