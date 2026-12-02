package corpusreaders

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The strict profile: what a reader refuses in bytes it did not write, beyond
// what encoding/json refuses. It is the profile of the Python readers'
// packaging/agent_evidence_vectors/strictjson.py, and
// testdata/strict-json-profile.json holds the two to one table.
//
//   - Text that is not UTF-8. encoding/json replaces an invalid byte inside a
//     string with U+FFFD and reads on; CPython refuses the bytes.
//   - A \u escape naming half of a surrogate pair. encoding/json replaces it
//     with U+FFFD, so the member names "\ud800" and "\udbff" are one repeated
//     member here and two members in CPython, which keeps lone surrogates.
//   - More than strictMaxDepth arrays and objects open at once. encoding/json
//     reads 10000, CPython as deep as its stack, which differs by version.
//   - An integer literal of more than strictMaxIntegerDigits digits, which
//     CPython converts or refuses by an interpreter setting.
//   - A number literal that overflows a double, such as 1e400. json.Unmarshal
//     into a float64 refuses it, but a decoder with UseNumber keeps the text and
//     reads on, while CPython reads it as infinity, which the Python profile
//     refuses.
//   - An object that names one member twice (errRepeatedMember below).
const (
	// strictMaxDepth is MAX_DEPTH in strictjson.py and maxParseDepth in aee/jcs.go.
	strictMaxDepth = 128
	// strictMaxIntegerDigits is MAX_INTEGER_DIGITS in strictjson.py: the smallest
	// digit limit CPython lets a configuration set, so every integer the profile
	// admits converts under every configuration.
	strictMaxIntegerDigits = 640
)

var (
	// errRepeatedMember is the refusal for an object that names one member twice.
	errRepeatedMember = errors.New("repeated object member")
	errNotUTF8        = errors.New("JSON text is not UTF-8")
	errLoneSurrogate  = errors.New("a \\u escape names half of a surrogate pair")
	errTooDeep        = fmt.Errorf("more than %d arrays and objects open at once", strictMaxDepth)
	errLongInteger    = fmt.Errorf("an integer literal of more than %d digits", strictMaxIntegerDigits)
	errNumberOverflow = errors.New("a number literal overflows a double")
)

// strictUnmarshal is json.Unmarshal for bytes a reader did not write: bytes
// outside the strict profile are refused before they are decoded, so the Go and
// Python rails never judge different readings of one record.
func strictUnmarshal(data []byte, v any) error {
	if err := strictCheck(data); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// strictUnmarshalExcept is strictUnmarshal for a top-level object whose member
// `except` is left unchecked for repeated members: a repeated member inside that
// one value is named by a later rule of the reader, and refusing it here would
// replace the named verdict with an unparsed envelope. A repeated member
// anywhere else, the top level included, is still refused, and the rest of the
// profile holds for the whole text.
func strictUnmarshalExcept(body []byte, v any, except string) error {
	if err := strictProfile(body); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return json.Unmarshal(body, v)
	}
	seen := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, _ := key.(string)
		if seen[name] {
			return fmt.Errorf("%w %q", errRepeatedMember, name)
		}
		seen[name] = true
		if name == except {
			var skip json.RawMessage
			err = dec.Decode(&skip)
		} else {
			err = walkUnique(dec)
		}
		if err != nil {
			return err
		}
	}
	return json.Unmarshal(body, v)
}

// strictCanonical is the tagged, language-neutral form of a decoded value that
// strictjson.canonical writes for the Python readers, so two readings of one
// text compare as strings: n, t and f; s:<hex of the UTF-8 bytes>;
// i:<decimal> for an integer; d:<16 hex digits of the IEEE-754 bits> for a
// float; [a,b]; and {k=v,...} with the members sorted by the UTF-8 bytes of
// their names. A number must arrive as json.Number: a float64 has already lost
// whether the text wrote an integer, so it has no canonical form.
func strictCanonical(v any) (string, error) {
	var b strings.Builder
	if err := writeCanonical(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeCanonical(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("n")
	case bool:
		if x {
			b.WriteString("t")
		} else {
			b.WriteString("f")
		}
	case string:
		b.WriteString("s:")
		b.WriteString(hex.EncodeToString([]byte(x)))
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			n, ok := new(big.Int).SetString(s, 10)
			if !ok {
				return fmt.Errorf("%q is not a JSON integer", s)
			}
			b.WriteString("i:")
			b.WriteString(n.String())
			return nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) || math.IsInf(f, 0) {
			return fmt.Errorf("%q is not a finite JSON number", s)
		}
		fmt.Fprintf(b, "d:%016x", math.Float64bits(f))
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		names := make([]string, 0, len(x))
		for name := range x {
			names = append(names, name)
		}
		sort.Strings(names)
		b.WriteByte('{')
		for i, name := range names {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("s:")
			b.WriteString(hex.EncodeToString([]byte(name)))
			b.WriteByte('=')
			if err := writeCanonical(b, x[name]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("no canonical form for a %T", v)
	}
	return nil
}

// strictCheck refuses bytes that are not one JSON value inside the strict
// profile, a repeated member at any depth included. Bytes that are not one JSON
// value are refused with the decoder's own error, which is the error
// json.Unmarshal would have returned.
func strictCheck(data []byte) error {
	if err := strictProfile(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkUnique(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return json.Unmarshal(data, new(any))
	}
	return nil
}

func walkUnique(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := key.(string)
			if seen[name] {
				return fmt.Errorf("%w %q", errRepeatedMember, name)
			}
			seen[name] = true
			if err := walkUnique(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkUnique(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// strictProfile scans the raw bytes once for what the strict profile refuses
// and encoding/json does not. It reads the text lexically and leaves the JSON
// grammar to the decoder: a text it passes may still not parse, and one it
// refuses is refused whatever else is wrong with it.
func strictProfile(data []byte) error {
	if !utf8.Valid(data) {
		return errNotUTF8
	}
	depth := 0
	for i := 0; i < len(data); {
		switch c := data[i]; {
		case c == '"':
			n, err := profileString(data[i:])
			if err != nil {
				return err
			}
			i += n
		case c == '[' || c == '{':
			depth++
			if depth > strictMaxDepth {
				return errTooDeep
			}
			i++
		case c == ']' || c == '}':
			depth--
			i++
		case c == '-' || (c >= '0' && c <= '9'):
			j := i + 1
			for j < len(data) && isNumberByte(data[j]) {
				j++
			}
			if err := profileNumber(string(data[i:j])); err != nil {
				return err
			}
			i = j
		default:
			i++
		}
	}
	return nil
}

func isNumberByte(c byte) bool {
	return (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-'
}

// profileNumber refuses an integer literal past strictMaxIntegerDigits and a
// number literal whose nearest double is infinite, which is when CPython's
// float() reads it as infinity. A literal that underflows reads as zero in
// both and is admitted.
func profileNumber(token string) error {
	if !bytes.ContainsAny([]byte(token), ".eE") {
		digits := len(token)
		if token[0] == '-' {
			digits--
		}
		if digits > strictMaxIntegerDigits {
			return errLongInteger
		}
		return nil
	}
	f, err := strconv.ParseFloat(token, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil // not a number literal: the decoder refuses it
	}
	if math.IsInf(f, 0) {
		return errNumberOverflow
	}
	return nil
}

// profileString reads one string literal starting at b[0] ('"') and returns the
// bytes it spans, refusing a \u escape that names a surrogate outside a
// high-then-low pair. An unterminated literal spans the rest of the text; the
// decoder refuses it.
func profileString(b []byte) (int, error) {
	for i := 1; i < len(b); {
		switch b[i] {
		case '"':
			return i + 1, nil
		case '\\':
			n, err := profileEscape(b[i:])
			if err != nil {
				return 0, err
			}
			i += n
		default:
			i++
		}
	}
	return len(b), nil
}

func profileEscape(b []byte) (int, error) {
	if len(b) < 2 || b[1] != 'u' {
		return min(2, len(b)), nil
	}
	unit, ok := profileHex4(b[2:])
	if !ok {
		return min(6, len(b)), nil // a malformed escape: the decoder refuses it
	}
	switch {
	case unit >= 0xDC00 && unit <= 0xDFFF:
		return 0, errLoneSurrogate
	case unit >= 0xD800 && unit <= 0xDBFF:
		if len(b) < 12 || b[6] != '\\' || b[7] != 'u' {
			return 0, errLoneSurrogate
		}
		low, ok := profileHex4(b[8:])
		if !ok || low < 0xDC00 || low > 0xDFFF {
			return 0, errLoneSurrogate
		}
		return 12, nil
	}
	return 6, nil
}

func profileHex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}
