package corpusreaders

import (
	"errors"
	"strings"
	"testing"
)

// TestAgentActionDepthWaiverIsTheDepthAlone: the aia-c-12 waiver lifts the depth
// bound to strictWaivedMaxDepth and nothing else, and only for a member that
// names aia-c-12.
func TestAgentActionDepthWaiverIsTheDepthAlone(t *testing.T) {
	nest := func(n int, inner string) string {
		return strings.Repeat(`{"a":`, n) + inner + strings.Repeat("}", n)
	}
	deep := `{"predicateType":"p","x":` + nest(140, "1") + `}`
	waived := []string{"aia-c-1", depthCondition}

	statement, err := aaDecodeStatement([]byte(deep), waived)
	if err != nil || statement["predicateType"] != "p" {
		t.Fatalf("aia-c-12 member at depth 141: %v %v", statement, err)
	}
	if _, err := aaDecodeStatement([]byte(deep), []string{"aia-c-1"}); !errors.Is(err, errTooDeep) {
		t.Errorf("a member without aia-c-12 is read past the bound: %v", err)
	}
	repeated := `{"predicateType":"p","predicateType":"q","x":` + nest(140, "1") + `}`
	if _, err := aaDecodeStatement([]byte(repeated), waived); err == nil {
		t.Error("the waiver admits a repeated member")
	}
	constant := `{"predicateType":"p","x":` + nest(140, "NaN") + `}`
	if _, err := aaDecodeStatement([]byte(constant), waived); err == nil {
		t.Error("the waiver admits NaN")
	}
	if _, err := aaDecodeStatement([]byte(nest(513, "1")), waived); !errors.Is(err, errTooDeep) {
		t.Errorf("the waiver admits depth 513: %v", err)
	}
}
