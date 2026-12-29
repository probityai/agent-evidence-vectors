package corpusreaders_test

// The payment-chain-join reader derives every decision from the chain alone.
// Swapping the control's record for a denied member's must move the decision.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const pcjDir = "vectors-payment-chain-join"

const pcjControl = "allow-consistent-120-eur-chain"

func pcjStage(t *testing.T, member, body string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), pcjDir)
	copyTree(t, corpusPath(pcjDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "record.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func pcjRead(t *testing.T, member string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(pcjDir), "cases", member, "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestPaymentChainJoinCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(pcjDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["allow"] == 0 || counts["deny"] == 0 {
		t.Fatalf("both verdicts must be present: %v", counts)
	}
}

func TestPaymentChainJoinEachCheckMovesTheVerdict(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join(corpusPath(pcjDir), "cases"))
	if err != nil {
		t.Fatal(err)
	}
	denied := 0
	for _, entry := range entries {
		from := entry.Name()
		if !strings.HasPrefix(from, "reject-") {
			continue
		}
		denied++
		t.Run("the control with the record of "+from, func(t *testing.T) {
			dir := pcjStage(t, pcjControl, pcjRead(t, from))
			if got := scDerived(t, dir, pcjControl); !strings.Contains(got, "derived deny/") {
				t.Fatalf("want a derived deny, got %q", got)
			}
		})
	}
	if denied == 0 {
		t.Fatal("no denied member was found, so this test asserted nothing")
	}
	dir := pcjStage(t, "reject-payment-exceeds-approval", pcjRead(t, pcjControl))
	if got := scDerived(t, dir, "reject-payment-exceeds-approval"); !strings.Contains(got, "derived allow/chain_consistent") {
		t.Fatalf("want a derived allow, got %q", got)
	}
}

func TestPaymentChainJoinUnreadableInputsAreFindings(t *testing.T) {
	dir := pcjStage(t, pcjControl, "{")
	if got := scDerived(t, dir, pcjControl); !strings.Contains(got, "record.json does not parse") {
		t.Fatalf("want a parse finding, got %q", got)
	}
	dir = pcjStage(t, pcjControl, "[]")
	if got := scDerived(t, dir, pcjControl); !strings.Contains(got, "derived deny/contract_id_missing") {
		t.Fatalf("want contract_id_missing for a record that is not an object, got %q", got)
	}
}
