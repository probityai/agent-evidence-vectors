package corpusreaders

import (
	"bytes"
	"crypto/ed25519"
)

// ed25519Verify is ed25519.Verify held to the point decoding of RFC 8032 section 5.1.3.
// crypto/ed25519 also reads a public key whose y is p or more, and a zero x with its sign
// bit set. Those are second spellings of a few small-order points, the Python readers refuse
// them, and under a small-order key a signature with a zero scalar verifies over messages
// nobody signed. The signature needs no such check: crypto/ed25519 compares R as bytes and
// refuses a scalar out of range.
func ed25519Verify(key, message, sig []byte) bool {
	return ed25519KeyDecodes(key) && ed25519.Verify(key, message, sig)
}

// ed25519KeyDecodes says whether the key is the size of a point and spells its y below p,
// with the sign bit clear when x is zero, which only y = 1 and y = -1 give. Whether the y is
// on the curve is left to ed25519.Verify.
func ed25519KeyDecodes(key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	y := bytes.Clone(key)
	y[31] &= 0x7f
	negative := key[31]&0x80 != 0
	if bytes.Equal(y, append([]byte{1}, make([]byte, 31)...)) {
		return !negative
	}
	if y[31] != 0x7f || !bytes.Equal(y[1:31], bytes.Repeat([]byte{0xff}, 30)) {
		return true // below 2^255 - 256
	}
	// p = 2^255 - 19 ends in 0xed, and y = -1 is p - 1.
	return y[0] < 0xec || y[0] == 0xec && !negative
}
