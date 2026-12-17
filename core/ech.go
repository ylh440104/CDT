package cdt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
)

const (
	echVersion       = 0xfe0d
	echKEMX25519     = 0x0020
	echKDFHKDF       = 0x0001
	echAEADAESGCM256 = 0x0001
	echAEADChaCha20  = 0x0002
)

type ECHKey struct {
	Config []byte

	List []byte

	PrivateKey []byte

	PublicName string
}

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
	content.WriteByte(0x01)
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
	writeUint16(&content, 0)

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

func ECHListFromConfig(config []byte) []byte {
	var b bytes.Buffer
	writeUint16(&b, uint16(len(config)))
	b.Write(config)
	return b.Bytes()
}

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
	rest = rest[1:]
	if len(rest) < 1 {
		return "", 0, nil, errECHListShort
	}
	nlen := int(rest[0])
	if 1+nlen > len(rest) {
		return "", 0, nil, errECHListShort
	}
	return string(rest[1 : 1+nlen]), configID, pubKey, nil
}
