package cdt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func TestHKDFRFC5869Case1(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")

	prk := hkdfExtract(sha256.New, salt, ikm)
	wantPRK := "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
	if hex.EncodeToString(prk) != wantPRK {
		t.Fatalf("prk mismatch:\n got %s\nwant %s", hex.EncodeToString(prk), wantPRK)
	}

	okm := hkdfExpandOnly(sha256.New, prk, info, 42)
	wantOKM := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if hex.EncodeToString(okm) != wantOKM {
		t.Fatalf("okm mismatch:\n got %s\nwant %s", hex.EncodeToString(okm), wantOKM)
	}
}

func TestLabelHeaderStructure(t *testing.T) {
	got := labelHeader(32, "c hs traffic", []byte{0xaa, 0xbb})
	want := append([]byte{0x00, 0x20, 0x12}, []byte("tls13 c hs traffic")...)
	want = append(want, 0x02, 0xaa, 0xbb)
	if !bytes.Equal(got, want) {
		t.Fatalf("label header mismatch:\n got %x\nwant %x", got, want)
	}

	empty := labelHeader(16, "key", nil)
	if empty[0] != 0x00 || empty[1] != 0x10 || empty[2] != 0x09 {
		t.Fatalf("bad prefix: %x", empty[:3])
	}
	if string(empty[3:12]) != "tls13 key" {
		t.Fatalf("bad label: %q", empty[3:12])
	}
	if empty[12] != 0x00 {
		t.Fatalf("context length must be 0")
	}
}

func TestExpandLabelProperties(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	a := expandLabel(sha256.New, secret, "key", nil, 16)
	if len(a) != 16 {
		t.Fatalf("len %d", len(a))
	}
	b := expandLabel(sha256.New, secret, "iv", nil, 16)
	if bytes.Equal(a, b) {
		t.Fatal("label not mixed in")
	}
	c := expandLabel(sha256.New, secret, "key", []byte{1}, 16)
	if bytes.Equal(a, c) {
		t.Fatal("context not mixed in")
	}
	d := expandLabel(sha256.New, secret, "key", nil, 32)
	if len(d) != 32 {
		t.Fatalf("len %d", len(d))
	}
	if bytes.Equal(a, d[:16]) {
		t.Fatal("output length is bound into the label, prefixes must differ")
	}
}

func TestNonceForIsCounter(t *testing.T) {
	iv := bytes.Repeat([]byte{0x11}, 12)
	n0 := nonceFor(iv, 0)
	if !bytes.Equal(n0, iv) {
		t.Fatal("seq 0 must equal iv")
	}
	n1 := nonceFor(iv, 1)
	if n1[11] != iv[11]^1 {
		t.Fatalf("seq 1 must flip last byte: %x", n1)
	}
	n2 := nonceFor(iv, 0x0102)
	if n2[10] != iv[10]^0x01 || n2[11] != iv[11]^0x02 {
		t.Fatalf("seq encoding wrong: %x", n2)
	}
}

func TestDerivePathsUnique(t *testing.T) {
	a := DeriveFLVPath([]byte("secret-a"))
	b := DeriveFLVPath([]byte("secret-b"))
	if a == b {
		t.Fatal("paths must differ across secrets")
	}
	if a != DeriveFLVPath([]byte("secret-a")) {
		t.Fatal("paths must be stable")
	}
	if DeriveWSPath([]byte("secret-a")) == a {
		t.Fatal("flv and ws paths must differ")
	}
}

func TestDeriveCamoPageUnique(t *testing.T) {
	a := DeriveCamoPage([]byte("secret-a"))
	b := DeriveCamoPage([]byte("secret-b"))
	if a == b {
		t.Fatal("pages must differ across secrets")
	}
	if a != DeriveCamoPage([]byte("secret-a")) {
		t.Fatal("pages must be stable")
	}
	base := DeriveAPIBase([]byte("secret-a"))
	if !bytes.Contains([]byte(a), []byte(base+"/status")) {
		t.Fatal("page must reference its own api base")
	}
}
