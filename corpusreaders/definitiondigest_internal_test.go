package corpusreaders

import (
	"encoding/json"
	"testing"
)

// The number form is the ECMAScript one RFC 8785 names, and the order of
// member names is by UTF-16 code unit, not by code point.
func TestDefinitionDigestNumberForm(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"10000", "10000", true},
		{"10000.0", "10000", true},
		{"0.01", "0.01", true},
		{"1e-7", "1e-7", true},
		{"1.5e-7", "1.5e-7", true},
		{"0.000001", "0.000001", true},
		{"-0.5", "-0.5", true},
		{"-0", "0", true},
		{"0.0", "0", true},
		{"123456789.125", "123456789.125", true},
		{"5e-324", "5e-324", true},
		{"9007199254740991", "9007199254740991", true},
		{"9007199254740992", "", false},
		{"-9007199254740992", "", false},
		{"1e20", "", false},
		{"1e999", "", false},
	}
	for _, c := range cases {
		got, ok, err := defdNumber(json.Number(c.in))
		if err != nil || ok != c.ok || got != c.want {
			t.Errorf("%s: got %q %v %v, want %q %v", c.in, got, ok, err, c.want, c.ok)
		}
	}
	if _, _, err := defdNumber(json.Number("not-a-number")); err == nil {
		t.Error("a malformed number must be an error")
	}
}

func TestDefinitionDigestMemberOrderIsByUTF16Unit(t *testing.T) {
	// U+1F600 is the surrogate pair D83D DE00, which sorts before U+FFFF; by
	// code point it sorts after.
	if !defdUTF16Less("\U0001F600", "￿") || defdUTF16Less("￿", "\U0001F600") {
		t.Error("a supplementary-plane name must sort before U+FFFF")
	}
	if !defdUTF16Less("a", "ab") || defdUTF16Less("ab", "a") || defdUTF16Less("a", "a") {
		t.Error("a prefix sorts first and equal names do not sort")
	}
}

func TestDefinitionDigestEscapesAndUnsupportedValues(t *testing.T) {
	obj := map[string]any{"s": "q\"\\\b\f\n\r\t\x01\u007f", "n": nil, "t": true, "f": false}
	got, err := defdDigest(obj)
	if err != nil || got == "" {
		t.Fatalf("digest: %q %v", got, err)
	}
	if _, err := defdDigest(map[string]any{"x": 1}); err == nil {
		t.Error("a Go int is not a value a decoded document holds")
	}
}
