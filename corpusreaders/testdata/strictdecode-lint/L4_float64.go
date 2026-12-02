package fixture

import "encoding/json"

// L4: a json.Number read as a double outside pynumber.go.
func readFloat(n json.Number) float64 {
	f, _ := n.Float64()
	return f
}
