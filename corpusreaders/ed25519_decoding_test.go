package corpusreaders

import (
	"crypto/ed25519"
	"math/big"
	"testing"
)

// The rule written a second way, by the arithmetic of RFC 8032 section 5.1.3 steps 1 and 4.
func rfc8032KeyDecodes(key []byte) bool {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	bigEndian := make([]byte, len(key))
	for i, b := range key {
		bigEndian[len(key)-1-i] = b
	}
	y := new(big.Int).SetBytes(bigEndian)
	negative := y.Bit(255) == 1
	y.SetBit(y, 255, 0)
	if y.Cmp(p) >= 0 {
		return false
	}
	square := new(big.Int).Mod(new(big.Int).Mul(y, y), p)
	return !negative || square.Cmp(big.NewInt(1)) != 0
}

func TestEd25519KeyDecodesAsRFC8032Says(t *testing.T) {
	keys, refused := 0, 0
	for _, top := range []byte{0x00, 0x7e, 0x7f, 0x80, 0xfe, 0xff} {
		for _, fill := range []byte{0x00, 0x01, 0xfe, 0xff} {
			for low := 0; low < 256; low++ {
				key := make([]byte, ed25519.PublicKeySize)
				for i := range key {
					key[i] = fill
				}
				key[0], key[31] = byte(low), top
				want := rfc8032KeyDecodes(key)
				if got := ed25519KeyDecodes(key); got != want {
					t.Fatalf("key %x: got %v, RFC 8032 says %v", key, got, want)
				}
				keys++
				if !want {
					refused++
				}
			}
		}
	}
	// 19 values of y from p to 2^255-1 under each sign, and the two zero x with the sign set.
	if refused != 2*19+2 {
		t.Fatalf("%d of %d keys refused", refused, keys)
	}
	for _, size := range []int{0, 31, 33} {
		if ed25519KeyDecodes(make([]byte, size)) {
			t.Errorf("a key of %d bytes decodes", size)
		}
	}
}
