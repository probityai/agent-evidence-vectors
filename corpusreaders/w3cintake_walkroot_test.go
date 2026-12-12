//go:build unix

package corpusreaders

import (
	"os"
	"path/filepath"
	"testing"
)

// The listing a member root draws and the reads that judge it refuse the same entries:
// a member root with one symlinked file draws the finding that its tree does not match
// its tree digest and the ground that the checker's source cannot be listed, whether the
// linked file lies under the checker or in a complete boundary directory, and the
// link's target is never hashed under the link's name.
func TestIntakeListingAndReadRefuseTheSameEntries(t *testing.T) {
	for _, rel := range []string{"checker/check.sh", "suite/cases/c1.json"} {
		t.Run(rel, func(t *testing.T) {
			dir, outside := pwStage(t, pwIntake)
			path := filepath.Join(dir, "trees", "base", filepath.FromSlash(rel))
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(outside, "copy.bin")
			if err := os.WriteFile(target, original, 0o600); err != nil {
				t.Fatal(err)
			}
			pwLink(t, path, target)
			result := pwJudge(t, dir)
			if !pwHas(result, "vd195e97000963f8b", "the tree under the member's root does not match its tree digest") {
				t.Errorf("the linked file was listed and hashed under its own name: %v", pwFindings(result))
			}
			if !pwHas(result, "vd195e97000963f8b", "the checker refuses under") {
				t.Errorf("the linked file drew no ground: %v", pwFindings(result))
			}
		})
	}
}
