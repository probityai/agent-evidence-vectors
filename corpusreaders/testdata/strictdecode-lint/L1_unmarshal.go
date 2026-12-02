package fixture

import "encoding/json"

// L1: a reader decoding with json.Unmarshal.
func readUnmarshal(b []byte) (any, error) {
	var v any
	err := json.Unmarshal(b, &v)
	return v, err
}
