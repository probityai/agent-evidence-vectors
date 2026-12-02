package fixture

import (
	"encoding/json"
	"strconv"
)

// L4: a json.Number read through its text, which bypasses Float64 and Int64.
func readText(n json.Number) (int64, error) {
	return strconv.ParseInt(string(n), 10, 64)
}
