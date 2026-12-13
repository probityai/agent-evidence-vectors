package corpusreaders

// A stated profile or a digest that is not I-JSON text has no value both readers
// hold alike: encoding/json reads a lone surrogate as U+FFFD, and the Python
// reader keeps it. The Go reader keeps the profile as the token not-ijson and
// never calls two such digests equal, as the Python reader does.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tddSeedWith is a committed member with the string value of one side member
// replaced by a literal spelled as given: observation is the first side in the
// record's bytes, pin the second.
func tddSeedWith(t *testing.T, member, observation, pin string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "corpora", "vectors-tool-descriptor-digest", "cases",
		"match-descriptor-unchanged", "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	text, key := string(body), `"`+member+`": `
	first := strings.Index(text, key)
	second := first + 1 + strings.Index(text[first+1:], key)
	if first < 0 || second <= first {
		t.Fatalf("the seed does not name %s twice", member)
	}
	span := func(at int) (int, int) {
		start := at + len(key)
		return start, start + 1 + strings.IndexByte(text[start+1:], '"') + 1
	}
	s2, e2 := span(second)
	text = text[:s2] + pin + text[e2:]
	s1, e1 := span(first)
	return []byte(text[:s1] + observation + text[e1:])
}

func TestDescriptorDigestAProfileThatIsNotIJSONIsRetainedAsOneToken(t *testing.T) {
	for _, literal := range []string{`"\ud800"`, `"\udc00x"`, `"\ud800\ud800"`, "\"﷐\"", `"\ufdd0"`,
		`"\ud83f\udffe"`, `"🿾"`, `"\uffff"`, "\"\uffff\""} {
		t.Run(literal, func(t *testing.T) {
			record, err := tddRead(tddSeedWith(t, "profile", literal, `"x"`))
			if err != nil {
				t.Fatalf("the record is read: %v", err)
			}
			if got := tddDecide(record); got.Reason != "record_not_ijson" {
				t.Fatalf("want record_not_ijson, got %v", got)
			}
			kept := tddRetain(record)
			if kept.Observation != "not-ijson" || kept.Pin != "x" {
				t.Fatalf("want observation not-ijson and pin x, got %+v", kept)
			}
		})
	}
}

func TestDescriptorDigestDigestsThatAreNotIJSONAreNeverEqual(t *testing.T) {
	for _, pair := range [][2]string{{`"\ud800"`, `"\udc00"`}, {`"\ud800"`, `"\ud800"`}, {`"\ud800"`, `"\ufffd"`},
		{`"\ufdd0"`, `"\ufdd0"`}} {
		t.Run(pair[0]+pair[1], func(t *testing.T) {
			record, err := tddRead(tddSeedWith(t, "digest", pair[0], pair[1]))
			if err != nil {
				t.Fatalf("the record is read: %v", err)
			}
			if kept := tddRetain(record); kept.DigestsEqual != "false" {
				t.Fatalf("want digestsEqual false, got %+v", kept)
			}
		})
	}
	record, err := tddRead(tddSeedWith(t, "digest", `"\ufffd"`, `"\ufffd"`))
	if err != nil {
		t.Fatal(err)
	}
	if kept := tddRetain(record); kept.DigestsEqual != "true" {
		t.Fatalf("two equal I-JSON digests are equal, got %+v", kept)
	}
}
