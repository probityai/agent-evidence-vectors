package corpusreaders

import "testing"

// The instants both readers accept and refuse, the same lists the Python
// tests hold, so the two readers agree on every time they read.
func TestIdentityBindingInstantProfile(t *testing.T) {
	for _, text := range []string{"2026-01-01T00:00:00Z", "2026-01-01T00:00:00.5Z",
		"2026-01-01T00:00:00.123456+05:30", "2026-01-01T00:00:00-23:59"} {
		if _, err := ibParseInstant(text, "instant"); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	for _, value := range []any{"2026-01-01 00:00:00Z", "2026-01-01", "2026-01-01T00:00:00",
		"2026-01-01t00:00:00Z", "2026-01-01T00:00:00z", " 2026-01-01T00:00:00Z",
		"2026-01-01T00:00:00Z\n", "\u0662026-01-01T00:00:00Z", "2026-01-01T00:00Z",
		"2026-02-30T00:00:00Z", "2026-01-01T24:00:00Z", "2026-12-31T23:59:60Z",
		"2026-01-01T00:00:00+24:00", "0000-01-01T00:00:00Z", "2026-01-01T00:00:00.1234567Z",
		"20260101T000000Z", 5, nil} {
		if _, err := ibParseInstant(value, "instant"); err == nil {
			t.Errorf("%v parsed", value)
		}
	}
}
