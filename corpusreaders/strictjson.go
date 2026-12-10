package corpusreaders

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// errRepeatedMember is the refusal for an object that names one member twice.
var errRepeatedMember = errors.New("repeated object member")

// strictUnmarshal is json.Unmarshal for bytes a reader did not write. encoding/json
// already refuses NaN, Infinity and a literal too large for a float64, and keeps the
// LAST of two members with one name. A reader in another language may keep the first,
// and a signature covers the bytes rather than either reading, so a record that
// repeats a member is a record two readers judge two ways. It is refused here before it
// is decoded, as the Python readers refuse it (packaging/agent_evidence_vectors/
// strictjson.py), so the two rails never judge different members of one record.
func strictUnmarshal(data []byte, v any) error {
	if err := refuseRepeatedMembers(data); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// strictUnmarshalExcept is strictUnmarshal for a top-level object whose member
// `except` is left unchecked: a repeated member inside that one value is named by a
// later rule of the reader, and refusing it here would replace the named verdict with
// an unparsed envelope. A repeated member anywhere else, the top level included, is
// still refused.
func strictUnmarshalExcept(body []byte, v any, except string) error {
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

// The two-rail byte profile: decodeProfiled accepts exactly the bytes the Python
// readers' strictjson.loads_profiled accepts, and both are held to one table of
// probes (testdata/reader-byte-probes.json). On top of strictUnmarshal's rules
// it refuses bytes that are not UTF-8 and a byte order mark (encoding/json turns
// invalid bytes into U+FFFD, Python's json.loads on bytes detects UTF-16 and
// drops a BOM); a \u escape naming half of a surrogate pair, in a value or a
// member name (encoding/json turns it into U+FFFD, Python keeps it, so two
// different escapes compare equal here and unequal there); nesting deeper than
// profileMaxDepth (encoding/json's own limit is 10000, Python's is its
// recursion limit); an integer literal of more than profileMaxIntegerDigits
// digits (CPython's default conversion limit, stated so neither rail inherits
// it); and a literal with a fraction or exponent that overflows a float64.
// Numbers are kept exact as json.Number.
const (
	profileMaxDepth         = 128
	profileMaxIntegerDigits = 4300
)

var errNotProfile = errors.New("outside the two-rail JSON byte profile")

// decodeProfiled is decodeJSONNumbers for bytes that meet the byte profile.
func decodeProfiled(data []byte) (any, error) {
	if err := checkProfile(data); err != nil {
		return nil, err
	}
	return decodeJSONNumbers(data)
}

// checkProfile applies the profile's byte rules. Bytes the rules do not reach,
// such as a malformed escape or literal, are left to the decoder, which refuses
// them.
func checkProfile(data []byte) error {
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		return fmt.Errorf("%w: a byte order mark", errNotProfile)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: not UTF-8", errNotProfile)
	}
	depth := 0
	for at := 0; at < len(data); {
		switch c := data[at]; {
		case c == '"':
			next, err := profileString(data, at+1)
			if err != nil {
				return err
			}
			at = next
			continue
		case c == '[' || c == '{':
			if depth++; depth > profileMaxDepth {
				return fmt.Errorf("%w: nesting deeper than %d", errNotProfile, profileMaxDepth)
			}
		case c == ']' || c == '}':
			depth--
		case c == '-' || (c >= '0' && c <= '9'):
			start := at
			for at < len(data) && strings.IndexByte("+-.eE0123456789", data[at]) >= 0 {
				at++
			}
			if err := profileNumber(string(data[start:at])); err != nil {
				return err
			}
			continue
		}
		at++
	}
	return nil
}

func profileHex4(data []byte, at int) (rune, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	var code rune
	for _, c := range data[at : at+4] {
		digit := strings.IndexByte("0123456789abcdef0123456789ABCDEF", c)
		if digit < 0 {
			return 0, false
		}
		code = code<<4 | rune(digit%16)
	}
	return code, true
}

// profileString returns the index after the string whose content starts at at,
// and refuses a lone surrogate escape.
func profileString(data []byte, at int) (int, error) {
	for at < len(data) {
		switch data[at] {
		case '"':
			return at + 1, nil
		case '\\':
			if at+1 >= len(data) || data[at+1] != 'u' {
				at += 2
				continue
			}
			code, ok := profileHex4(data, at+2)
			if ok && code >= 0xd800 && code <= 0xdbff {
				low, lowOK := rune(0), false
				if at+8 <= len(data) && data[at+6] == '\\' && data[at+7] == 'u' {
					low, lowOK = profileHex4(data, at+8)
				}
				if !lowOK || low < 0xdc00 || low > 0xdfff {
					return 0, fmt.Errorf("%w: lone surrogate escape \\u%04x", errNotProfile, code)
				}
				at += 12
				continue
			}
			if ok && code >= 0xdc00 && code <= 0xdfff {
				return 0, fmt.Errorf("%w: lone surrogate escape \\u%04x", errNotProfile, code)
			}
			at += 6
		default:
			at++
		}
	}
	return len(data), nil
}

func profileNumber(literal string) error {
	if strings.ContainsAny(literal, ".eE") {
		f, err := strconv.ParseFloat(literal, 64)
		if math.IsInf(f, 0) && errors.Is(err, strconv.ErrRange) {
			return fmt.Errorf("%w: number %s overflows to a non-finite value", errNotProfile, literal)
		}
		return nil // a literal ParseFloat refuses otherwise is not JSON; the decoder refuses it
	}
	if digits := len(strings.TrimPrefix(literal, "-")); digits > profileMaxIntegerDigits {
		return fmt.Errorf("%w: an integer of %d digits exceeds %d", errNotProfile, digits, profileMaxIntegerDigits)
	}
	return nil
}

// refuseRepeatedMembers walks one JSON value and refuses an object, at any depth,
// that names a member twice. Bytes that are not one JSON value are refused with the
// decoder's own error, which is the error json.Unmarshal would have returned.
func refuseRepeatedMembers(data []byte) error {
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
