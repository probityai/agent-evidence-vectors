package fixture

// L2: a type switch with a float64 case on a decoded value.
func readSwitch(v any) string {
	switch x := v.(type) {
	case float32, float64:
		return "number"
	case string:
		return x
	}
	return ""
}
