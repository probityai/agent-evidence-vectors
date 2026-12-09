package corpusreaders_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const x402IdentityCorpus = "vectors-x402-identity-wg-use-cases"

func TestX402IdentityUseCasesCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(x402IdentityCorpus))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() {
		t.Fatalf("corpus findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["accepted"] != 4 || counts["rejected"] != 17 || counts["indeterminate"] != 6 {
		t.Fatalf("counts: %v", counts)
	}
}

// An order member's decision lives in authority.json and dispatched.bin as well as
// case.json, so the twin swap copies every file of the twin, not only case.json.
func x402IdentityStageWithFiles(t *testing.T, member, from string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), x402IdentityCorpus)
	copyTree(t, corpusPath(x402IdentityCorpus), copied)
	source := filepath.Join(copied, "cases", from)
	target := filepath.Join(copied, "cases", member)
	entries, err := os.ReadDir(source)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range old {
		if err := os.Remove(filepath.Join(target, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(source, entry.Name())) // #nosec G304 -- a test reading its own copy
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, entry.Name()), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return copied
}

func TestX402IdentityUseCasesReaderDerivesRatherThanEchoes(t *testing.T) {
	for rejected, accepted := range rlTwins(t, x402IdentityCorpus) {
		for _, pair := range [][2]string{{rejected, accepted}, {accepted, rejected}} {
			member, from := pair[0], pair[1]
			t.Run(member+"<-"+from, func(t *testing.T) {
				result, err := corpusreaders.Judge(x402IdentityStageWithFiles(t, member, from))
				if err != nil {
					t.Fatalf("judge: %v", err)
				}
				for _, m := range result.Members {
					if m.ID != member {
						continue
					}
					for _, f := range m.Findings {
						if strings.HasPrefix(f, "derived ") {
							return
						}
					}
					t.Fatalf("%s carries %s's files and the reader reported no moved decision: %v",
						member, from, m.Findings)
				}
				t.Fatalf("%s missing from the result", member)
			})
		}
	}
}
