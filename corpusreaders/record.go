package corpusreaders

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/probityai/agent-evidence-vectors/aee"
)

// maxRecordDepth bounds the nesting of a record, as the Python reader bounds it.
const maxRecordDepth = 128

// errNotIJSON reports a record carrying a string that is not I-JSON text.
var errNotIJSON = errors.New("a string of the record is not I-JSON")

// rawObject is the members of one JSON object, each value as the record spells it.
// A member is looked up by its exact name: encoding/json would fill a struct field
// from a member whose name differs only in case, which no other reader does.
type rawObject map[string]json.RawMessage

// objectOf reads raw as an object. Anything else, absent bytes included, is not one.
func objectOf(raw json.RawMessage) (rawObject, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var members rawObject
	if err := json.Unmarshal(trimmed, &members); err != nil {
		return nil, false
	}
	return members, true
}

// stringOf reads raw as a string. null is not a string.
func stringOf(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var text string
	if err := json.Unmarshal(trimmed, &text); err != nil {
		return "", false
	}
	return text, true
}

// readRecord applies the record grammar both languages share, in one order: one
// JSON text in UTF-8, nested at most maxRecordDepth deep; then every string literal
// I-JSON text (errNotIJSON); then no repeated member and no number past a double.
// Strings are checked on the record's bytes, before any decode replaces a lone
// surrogate with U+FFFD, and before the repeated-member rule, which that
// replacement would trip on two different names.
func readRecord(raw []byte) error {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return errors.New("not one JSON text in UTF-8")
	}
	literals, depth := scanRecord(raw)
	if depth > maxRecordDepth {
		return fmt.Errorf("nested deeper than %d", maxRecordDepth)
	}
	for _, literal := range literals {
		if err := aee.CheckIJSON(literal); err != nil {
			return errNotIJSON
		}
	}
	return strictUnmarshal(raw, new(any))
}

// scanRecord returns every string literal of valid JSON, quotes included, and the
// deepest nesting of objects and arrays.
func scanRecord(raw []byte) ([][]byte, int) {
	var literals [][]byte
	depth, deepest := 0, 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '{', '[':
			depth++
			deepest = max(deepest, depth)
		case '}', ']':
			depth--
		case '"':
			end := i + 1
			for ; raw[end] != '"'; end++ {
				if raw[end] == '\\' {
					end++
				}
			}
			literals = append(literals, raw[i:end+1])
			i = end
		}
	}
	return literals, deepest
}
