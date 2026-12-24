package corpusreaders

import "fmt"

func init() { register(gatewayRevocationReplay{}) }

// gatewayRevocationReplay is registered and NOT implemented, the same third state as
// delegationChain and scittCose: between "judged" and "unknown".
//
// The suite exists: corpora/vectors-gateway-revocation-replay/ carries the cases and a
// check_vectors.py that judges them through the reference reader
// packaging/agent_evidence_vectors/gatewayreplay.py (a gateway's journal replayed
// against the revocation lists it took up, one face at a time). No reader here ports
// that logic, so a directory run through this binary refuses by name and exits non-zero
// rather than reporting a corpus nothing read as clean. Run that corpus's
// check_vectors.py until a Go reader lands.
type gatewayRevocationReplay struct{}

func (gatewayRevocationReplay) Suite() string { return "gateway-revocation-replay/v1" }

func (s gatewayRevocationReplay) Judge(dir string, _ []byte) (*Result, error) {
	return nil, &JudgedElsewhereError{Suite: s.Suite(), Dir: dir, Check: "check_vectors.py", msg: fmt.Sprintf(
		"%s declares suite %q, which this binary knows and cannot yet judge: its only "+
			"reader is the Python reference reader (packaging/agent_evidence_vectors/gatewayreplay.py), "+
			"which replays a gateway journal against the revocation lists it took up and "+
			"answers allow, deny or not_established. Run that corpus's check_vectors.py until "+
			"a Go reader lands. This refusal is not a pass: a corpus nothing read is never "+
			"reported as clean",
		dir, s.Suite())}
}
