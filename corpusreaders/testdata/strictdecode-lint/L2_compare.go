package fixture

// L2: an interface value compared with a float constant, false for a json.Number.
func readCompare(m map[string]any) bool {
	return m["version"] == 1.0
}
