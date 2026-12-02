package fixture

// L3: a decode target that reaches a float64 field, lossy for an integer past 2^53.
type record struct {
	Grace struct {
		Seconds *float64 `json:"seconds"`
	} `json:"grace"`
}

func strictDecode(data []byte, v any) error { return nil }

func readField(b []byte) error {
	var r record
	return strictDecode(b, &r)
}
