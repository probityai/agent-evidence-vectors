package corpusreaders

// The frame reader of the 128-octet iqa attestation envelope, written solely from
// the text of draft-li-rttp-iqa-addressing-03 (Section 6.1 in part, the opening of
// Section 7, Section 7.2 and Section 7.2.1), before its author saw any case or any
// other checker. Only its names changed when it joined this package.
// attestationenvelope.go wraps it for the corpus.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

const ae128Length = 128

// ae128Envelope mirrors the field table of Section 7.2, in wire order. It holds
// only fixed-size values, so binary.Decode consumes exactly 128 octets.
type ae128Envelope struct {
	Magic       [4]byte
	Version     uint8
	Algorithm   uint8
	Flags       uint16
	LeaseExpiry uint64
	IntentShard [16]byte
	Attestation [sha256.Size]byte
	Organ       [8]byte
	Nonce       uint64
	Standing    uint8
	Reserved    [15]byte
	Extension   [32]byte
}

// The closed set of standing values.
const (
	ae128Ghost     = 0x00
	ae128Probation = 0x01
	ae128Radiant   = 0x02
	ae128Genesis   = 0x03
)

// ae128Read applies the verification procedure of Section 7.2 and returns
// ("accept", "frame_accepted") or ("reject", reason).
//
// key is the key material the receiver carries for the frame's organ; hasKey
// is false when it carries none. now is the receiver's clock in Unix seconds.
//
// Declared lease boundary (Section 6.1): the lease instant itself is fresh.
func ae128Read(frame []byte, key []byte, hasKey bool, now uint64) (decision, reason string) {
	if reason := ae128Malformed(frame); reason != "" {
		return "reject", reason
	}
	if expiry := binary.BigEndian.Uint64(frame[8:16]); expiry < now {
		return "reject", "lease_expired"
	}
	if !hasKey {
		return "reject", "organ_key_not_carried"
	}
	if !ae128Authentic(frame, key) {
		return "reject", "attestation_mismatch"
	}
	return "accept", "frame_accepted"
}

// ae128Malformed performs step (1). It returns the reason for the first check that
// fails, in the order the text lists them, or "" for a well-formed frame.
func ae128Malformed(frame []byte) string {
	if len(frame) != ae128Length {
		return "length_not_128"
	}
	var e ae128Envelope
	if _, err := binary.Decode(frame, binary.BigEndian, &e); err != nil {
		return "length_not_128" // too few octets: the only way Decode fails
	}
	switch {
	case string(e.Magic[:]) != "IQAE":
		return "magic_unknown"
	case e.Version != 1:
		return "version_unknown"
	case e.Algorithm != 1:
		return "algorithm_not_hmac_sha256"
	case e.Flags != 0:
		return "flags_nonzero"
	case !ae128ASCII(e.Organ):
		return "organ_not_ascii"
	}
	switch e.Standing {
	case ae128Ghost, ae128Probation, ae128Radiant, ae128Genesis:
	default:
		return "standing_outside_set"
	}
	if e.Reserved != [15]byte{} {
		return "reserved_nonzero"
	}
	if e.Extension != [32]byte{} {
		return "extension_nonzero"
	}
	return ""
}

func ae128ASCII(organ [8]byte) bool {
	for _, c := range organ {
		if c > 0x7f {
			return false
		}
	}
	return true
}

// ae128Authentic performs step (3) on a frame already known to be 128 octets long.
func ae128Authentic(frame, key []byte) bool {
	var unsigned [ae128Length]byte
	copy(unsigned[:], frame)
	clear(unsigned[32:64])
	mac := hmac.New(sha256.New, key)
	mac.Write(unsigned[:])
	return hmac.Equal(mac.Sum(nil), frame[32:64])
}
