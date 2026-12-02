package fixture

// L2: a float64 assertion on a decoded value, which never matches a json.Number.
func readAssert(v any) bool {
	f, ok := v.(float64)
	return ok && f > 1
}
