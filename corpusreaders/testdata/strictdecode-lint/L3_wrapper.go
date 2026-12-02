package fixture

// L3 through a wrapper: the decode entry sees a target typed any, and the
// float64 field is reachable only from the wrapper's caller, two calls up.
type evidence struct {
	AgeSeconds float64 `json:"evidenceAgeSeconds"`
}

func strictDecode(data []byte, v any) error { return nil }

func readJSON(name string, into any) error { return strictDecode([]byte(name), into) }

func readCase(dir string, into any) error { return readJSON(dir+"/case.json", into) }

func judge(dir string) error {
	var e evidence
	return readCase(dir, &e)
}
