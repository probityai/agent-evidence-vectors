//go:build unix

package corpusreaders_test

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPaymentMandateNeverFollowsALinkedFile(t *testing.T) {
	got := pmDerived(t, "delivery-uploaded-file-unsigned", func(caseDir string, _ map[string]any) {
		file := filepath.Join(caseDir, "delivery-note.txt")
		other := filepath.Join(caseDir, "real-note.txt")
		if err := os.Rename(file, other); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, file); err != nil {
			t.Fatal(err)
		}
	})
	if got != "rejected/delivery_evidence_missing" {
		t.Fatalf("a file replaced by a link to a file with the same bytes: %s", got)
	}
}
