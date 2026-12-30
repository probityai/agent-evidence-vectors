package corpusreaders

import "fmt"

func init() { register(claimEvidence{}) }

// claimEvidence names corpora/vectors-claim-evidence/, which answers several claims per
// member. No reader here ports that logic yet, so a directory run refuses by name and exits
// non-zero rather than reporting a corpus nothing read as clean. The refusal names the
// corpus's check_vectors.py, which judges it through the Python reference reader and which
// a step of the CI workflow runs.
type claimEvidence struct{}

func (claimEvidence) Suite() string { return "claim-evidence/v1" }

func (s claimEvidence) Judge(dir string, _ []byte) (*Result, error) {
	return nil, &JudgedElsewhereError{Suite: s.Suite(), Dir: dir, Check: "check_vectors.py", msg: fmt.Sprintf(
		"%s declares suite %q, which this binary knows and cannot yet judge: its only "+
			"reader is the Python reference reader (packaging/agent_evidence_vectors/claimevidence.py). "+
			"Run that corpus's check_vectors.py. This refusal is not a pass: a corpus nothing read "+
			"is never reported as clean",
		dir, s.Suite())}
}
