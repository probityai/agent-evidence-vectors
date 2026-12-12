package corpusreaders

import (
	"os"
	"testing"
)

// A manifest root or a record path that leaves the directory the operator
// named lists nothing; the same walk over a record path inside it does.
func TestIntakeWalkStaysUnderTheRoot(t *testing.T) {
	root, err := os.OpenRoot("../corpora/vectors-w3c-intake")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if got, complete := intakeWalk(root, "vectors", ".json", true); len(got) == 0 || !complete {
		t.Fatal("control: the corpus's own vectors directory listed nothing")
	}
	for _, rel := range []string{"..", "../corpora", "vectors/..", "/etc", "", "."} {
		if got, _ := intakeWalk(root, rel, "", true); got != nil {
			t.Errorf("intakeWalk(%q) listed %d files outside the root", rel, len(got))
		}
	}
}
