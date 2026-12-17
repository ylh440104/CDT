package cdt

import "errors"

var (
	errECHPublicName = errors.New("cdt: ech public name is required")
	errECHKeySize    = errors.New("cdt: unexpected ech public key size")
	errECHListShort  = errors.New("cdt: truncated ech config")
	errECHVersion    = errors.New("cdt: unsupported ech version")
	errECHKEM        = errors.New("cdt: unsupported ech kem")
)
