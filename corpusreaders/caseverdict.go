package corpusreaders

import (
	"fmt"
	"path/filepath"
)

// ErrNoCaseReader is returned for a suite CaseVerdict holds no one-case reader for.
var ErrNoCaseReader = fmt.Errorf("no one-case reader for this suite")

// CaseVerdict judges one case.json of a suite whose reader judges a case on its
// own, outside a corpus: the owner-checks and identity-binding readers. It
// returns the decision, the reason and the status of every required kind or
// check, or an error for input the reader gives no decision on, which is the
// Python reader's InvalidCase. It is the Go rail of the corpus contract
// "verifier case.json --json" (cmd/case-verdict), so the Python checker can run
// the Go reader as a verifier under test.
func CaseVerdict(suite, caseJSON string) (decision, reason string, statuses map[string]string, err error) {
	dir := filepath.Dir(caseJSON)
	if filepath.Base(caseJSON) != "case.json" {
		return "", "", nil, fmt.Errorf("%s is not a case.json", caseJSON)
	}
	switch suite {
	case ownerChecks{}.Suite():
		d, kinds, err := ocJudge(dir)
		if err != nil {
			return "", "", nil, err
		}
		return d.Decision, d.Reason, kinds, nil
	case identityBinding{}.Suite():
		c, err := ibLoad(dir)
		if err != nil {
			return "", "", nil, err
		}
		checks := c.statuses()
		d := ibDecide(checks)
		return d.Decision, d.Reason, checks, nil
	}
	return "", "", nil, fmt.Errorf("%w: %q", ErrNoCaseReader, suite)
}
