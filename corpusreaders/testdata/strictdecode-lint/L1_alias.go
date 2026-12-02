package fixture

import (
	"bytes"
	"encoding/json"
)

// L1: json.Unmarshal through an alias, and a Decoder method taken as a value.
var decode = json.Unmarshal

func readAlias(b []byte) (any, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	step := dec.Decode
	if err := step(&v); err != nil {
		return nil, err
	}
	return v, decode(b, &v)
}
