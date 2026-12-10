package corpusreaders

import (
	"bytes"
	"encoding/hex"
)

// ed25519FieldPrime is p = 2^255 - 19, little-endian, the bound a canonical
// y coordinate stays below.
var ed25519FieldPrime = [32]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

// ed25519SmallOrder is the eight canonical encodings of the points of small
// order (the torsion subgroup of order 8): the identity, the point of order 2,
// the two of order 4 and the four of order 8. A signature under any of them can
// be made with no private key (R the identity and s = 0 verifies under the
// identity), so none of them names a key.
var ed25519SmallOrder = [][]byte{
	ed25519Hex("0100000000000000000000000000000000000000000000000000000000000000"),
	ed25519Hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
	ed25519Hex("0000000000000000000000000000000000000000000000000000000000000000"),
	ed25519Hex("0000000000000000000000000000000000000000000000000000000000000080"),
	ed25519Hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
	ed25519Hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
	ed25519Hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
	ed25519Hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
}

func ed25519Hex(text string) []byte {
	out, err := hex.DecodeString(text)
	if err != nil {
		panic(err)
	}
	return out
}

// ed25519KeyAcceptable is the one encoding rule both identity-binding readers
// apply to a 32-byte Ed25519 public key when they decode it (the Python twin is
// agent_evidence_vectors.ed25519key.acceptable, and
// testdata/reader-byte-probes.json holds both to the same rows). A key is
// accepted only when:
//
//  1. it is canonical: with bit 255 (the sign of x) cleared, the little-endian
//     y is below p = 2^255 - 19, and the sign bit is not set where x is 0
//     (y = 1 and y = p - 1);
//  2. it is not one of the eight small-order encodings.
//
// crypto/ed25519.Verify accepts a non-canonical key and a small-order one, so
// a DID document publishing either would bind records anyone can make. The
// rule is about the encoding only: whether y is on the curve stays the verify
// primitive's question, which both rails answer the same way.
func ed25519KeyAcceptable(key []byte) bool {
	if len(key) != 32 {
		return false
	}
	y := append([]byte{}, key...)
	sign := y[31] >> 7
	y[31] &= 0x7f
	if !ed25519BelowPrime(y) {
		return false
	}
	if sign == 1 && (ed25519IsOne(y) || ed25519IsPrimeMinusOne(y)) {
		return false
	}
	for _, small := range ed25519SmallOrder {
		if bytes.Equal(key, small) {
			return false
		}
	}
	return true
}

// ed25519BelowPrime compares a little-endian 255-bit integer with p.
func ed25519BelowPrime(y []byte) bool {
	for i := 31; i >= 0; i-- {
		switch {
		case y[i] < ed25519FieldPrime[i]:
			return true
		case y[i] > ed25519FieldPrime[i]:
			return false
		}
	}
	return false // y == p
}

func ed25519IsOne(y []byte) bool {
	if y[0] != 1 {
		return false
	}
	for _, b := range y[1:] {
		if b != 0 {
			return false
		}
	}
	return true
}

func ed25519IsPrimeMinusOne(y []byte) bool {
	if y[0] != ed25519FieldPrime[0]-1 {
		return false
	}
	return bytes.Equal(y[1:], ed25519FieldPrime[1:])
}
