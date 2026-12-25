package corpusreaders

import (
	"path/filepath"
	"testing"
)

// No corpus record can leave the organ's key out, so the refusal is held here, on
// the published frame, which the same call accepts with the key.
func TestAE128FrameWithoutTheOrgansKeyIsRefused(t *testing.T) {
	record, err := aenvLoad(filepath.Join("..", "corpora", "vectors-attestation-envelope", "cases", "accept-published-vector"))
	if err != nil {
		t.Fatal(err)
	}
	frame, _ := aenvFrame(record)
	if decision, reason := ae128Read(frame, []byte(aenvTestKey), true, 0); decision != "accept" {
		t.Fatalf("with the key: got %s/%s", decision, reason)
	}
	if decision, reason := ae128Read(frame, nil, false, 0); decision != "reject" || reason != "organ_key_not_carried" {
		t.Fatalf("without the key: got %s/%s", decision, reason)
	}
}
