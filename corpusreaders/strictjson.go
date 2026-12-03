package corpusreaders

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	// strictWaivedMaxDepth is WAIVED_MAX_DEPTH in strictjson.py: the one other
	// depth bound a read may name (strictDecodeDepth), for a member built to test a
	// rail's own depth refusal. It is far below encoding/json's 10000 and below
	// CPython's default recursion headroom, and lifts the depth bound alone: every
	// other refusal of the profile still holds past it.
	strictWaivedMaxDepth = 512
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
	errTooDeep        = errors.New("more arrays and objects open at once than the depth bound")
	errLongInteger    = fmt.Errorf("an integer literal of more than %d digits", strictMaxIntegerDigits)
	errNumberOverflow = errors.New("a number literal overflows a double")
	errTrailingText   = errors.New("text after the JSON value")
)

// strictDecode is the one way a Go reader decodes bytes it did not write: the
// strict profile first (strictCheck, a repeated member at any depth included),
// then exactly one JSON value into v with every number an interface value holds
// kept as json.Number, then nothing after it. json.Unmarshal reads a number into
// an interface value as a float64, which refuses an integer the profile admits
// (309 to 640 digits) and merges two integers CPython keeps apart (2^53 + 1 and
// 2^53); a json.Number keeps the token, and pynumber.go reads it as CPython does.
// strictdecode_lint_internal_test.go refuses every other decode in the package.
func strictDecode(data []byte, v any) error {
	return strictDecodeDepth(data, v, strictMaxDepth)
}

// strictDecodeDepth is strictDecode under the depth bound maxDepth, which is
// strictMaxDepth or strictWaivedMaxDepth and nothing else: a third bound is a
// programming error and panics, so none appears by accident. The bound is a
// parameter of the one profile scan, so a waived read keeps every other refusal
// (UTF-8, lone surrogates, integer length, overflow, repeated members).
func strictDecodeDepth(data []byte, v any, maxDepth int) error {
	if err := strictCheckDepth(data, maxDepth); err != nil {
		return err
	}
	return decodeOneValue(data, v)
}

// StrictDecode is strictDecode for the commands under cmd/, which are other
// packages: a command reads its own control input through the same profile and
// the same decoder as every reader here.
func StrictDecode(data []byte, v any) error { return strictDecode(data, v) }

// strictDecodeExcept is strictDecode for a top-level object whose member
// `except` is left unchecked for repeated members: a repeated member inside that
// one value is named by a later rule of the reader, and refusing it here would
// replace the named verdict with an unparsed envelope. A repeated member
// anywhere else, the top level included, is still refused, and the rest of the
// profile holds for the whole text. A text whose top level is not an object has
// no member to exempt and is read by strictDecode.
func strictDecodeExcept(body []byte, v any, except string) error {
	if err := strictProfile(body, strictMaxDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return strictDecode(body, v)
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
	if _, err := dec.Token(); err != nil { // the closing brace
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errTrailingText
	}
	return decodeOneValue(body, v)
}

// strictDecodeExempt decodes the member strictDecodeExcept exempted, for the
// later rule of the reader that names a repeated member inside it: every other
// refusal of the profile holds (strictDecodeExcept scanned the whole text, and
// the member is scanned again here), and of two repeated members the last is
// kept, as encoding/json keeps it and as the Python twin's own object hook keeps
// it, so the rule that names the repeat reads the same value in both. Its two
// callers are the two strictDecodeExcept callers (aigeneration, receiptsignature).
func strictDecodeExempt(member []byte, v any) error {
	if err := strictProfile(member, strictMaxDepth); err != nil {
		return err
	}
	return decodeOneValue(member, v)
}

// strictTokenStream is the token-level reader for a reader with a JSON parser of
// its own (its own refusal codes, its own number domain, document order): the
// whole text has met the strict profile's scan (strictProfile: UTF-8, no lone
// surrogate escape, the depth bound, the integer length, no double overflow)
// before the first token is read (the number literals' two refusals excepted
// for a parser that names them itself, newStrictTokenStreamOwnNumbers), and
// numbers are json.Number. Object members
// are the parser's own: a parser built on this stream refuses a repeated member
// under its own code (adParseObject, cabDecode, cjDecode, doneDecode,
// teStrictObject), which a walk here would preempt, or its caller runs
// strictCheck first (rceParse), or its text is a member of a record that
// strictDecode already read whole (teConsumed, under scReadJSON).
type strictTokenStream struct{ dec *json.Decoder }

// newStrictTokenStream refuses a text the profile's scan refuses and otherwise
// streams its tokens.
func newStrictTokenStream(data []byte) (*strictTokenStream, error) {
	if err := strictProfile(data, strictMaxDepth); err != nil {
		return nil, err
	}
	return tokenStream(data), nil
}

// newStrictTokenStreamOwnNumbers is newStrictTokenStream for a parser that
// refuses number literals itself, in document order and under codes of its own,
// because its Python twin does so in json's parse_int and parse_float hooks
// rather than through strictjson.loads (agentdecision's adNumber, twin of
// corpora/vectors-agent-decision/canonical.py, whose lenient sweep admits an
// overflowing literal as null). The scan's other refusals (UTF-8, lone
// surrogates, the depth bound) hold for the whole text before the first token;
// the integer length and double overflow are the parser's to refuse.
func newStrictTokenStreamOwnNumbers(data []byte) (*strictTokenStream, error) {
	if err := strictScan(data, strictMaxDepth, false); err != nil {
		return nil, err
	}
	return tokenStream(data), nil
}

func tokenStream(data []byte) *strictTokenStream {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return &strictTokenStream{dec: dec}
}

// Token is the next token, as (*json.Decoder).Token reads it.
func (s *strictTokenStream) Token() (json.Token, error) { return s.dec.Token() }

// More reports whether the current array or object has another element.
func (s *strictTokenStream) More() bool { return s.dec.More() }

// Decode reads the next value into v, numbers in interface values as json.Number.
func (s *strictTokenStream) Decode(v any) error { return s.dec.Decode(v) }

// Ended reports whether the text holds nothing after the tokens read so far.
func (s *strictTokenStream) Ended() bool {
	_, err := s.dec.Token()
	return errors.Is(err, io.EOF)
}

// strictDecodePrefix reads the one JSON value text starts with into v, as
// Python's raw_decode reads a value at an index: the value's own bytes meet the
// strict profile and are decoded as strictDecode decodes them, and the bytes
// after it are left to the caller. It returns how many bytes the value spans,
// 0 when text does not start with one JSON value; a value that spans bytes but
// meets a refusal of the profile returns its span and that refusal.
func strictDecodePrefix(text []byte, v any) (int, error) {
	dec := json.NewDecoder(bytes.NewReader(text))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return 0, err
	}
	return int(dec.InputOffset()), strictDecode(raw, v)
}

// decodeOneValue decodes the one JSON value data holds into v, numbers held by
// an interface value kept as json.Number, and refuses anything after it.
func decodeOneValue(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errTrailingText
	}
	return nil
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
		n, ok := pyNumber(x)
		switch {
		case !ok:
			return errors.New("a json.Number that is not a JSON number")
		case n.isInt:
			b.WriteString("i:")
			b.WriteString(n.i.String())
		case math.IsInf(n.f, 0):
			return errors.New("a JSON number that overflows a double")
		default:
			fmt.Fprintf(b, "d:%016x", math.Float64bits(n.f))
		}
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
func strictCheck(data []byte) error { return strictCheckDepth(data, strictMaxDepth) }

// strictCheckDepth is strictCheck under the depth bound maxDepth (see
// strictDecodeDepth for the two bounds it admits).
func strictCheckDepth(data []byte, maxDepth int) error {
	if err := strictProfile(data, maxDepth); err != nil {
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
func strictProfile(data []byte, maxDepth int) error {
	return strictScan(data, maxDepth, true)
}

// strictScan is strictProfile, with the number literals' refusals (integer
// length, double overflow) made only when numbers is true; false serves
// newStrictTokenStreamOwnNumbers alone.
func strictScan(data []byte, maxDepth int, numbers bool) error {
	if maxDepth != strictMaxDepth && maxDepth != strictWaivedMaxDepth {
		panic(fmt.Sprintf("strict profile: depth bound %d is neither strictMaxDepth nor strictWaivedMaxDepth", maxDepth))
	}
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
			if depth > maxDepth {
				return fmt.Errorf("%w: more than %d", errTooDeep, maxDepth)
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
			if numbers {
				if err := profileNumber(string(data[i:j])); err != nil {
					return err
				}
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
