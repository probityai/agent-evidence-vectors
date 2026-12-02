package corpusreaders

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/probityai/agent-evidence-vectors/internal/identifiers"
)

func init() { register(authorityDispatch{}) }

// authorityDispatch judges corpora/vectors-authority-at-dispatch/. Each member is one
// record of an attempted dispatch and the bytes dispatched. The reader derives
// each member's decision with the checks the Python reader applies, in the
// same order, and names the first one that fails:
//
//  1. the record carries contractId: contract_id_missing;
//  2. contractId is the authority-at-dispatch contract: contract_id_unknown;
//  3. evidenceAgeSeconds is the decision time minus the observation time:
//     evidence_age_inconsistent;
//  4. that age is within the freshness limit: authority_evidence_stale;
//  5. no grant in the chain was revoked at or before the decision:
//     grant_revoked;
//  6. the decision falls inside every grant's window: grant_expired;
//  7. each hop's scope is a subset of the hop before: scope_amplified;
//  8. the dispatched tool, target and bytes are the approved ones and the tool
//     is in the last hop's scope: dispatch_not_approved.
//
// The reader also recomputes each member's declared dispatchMatchesApproval,
// because the corpus's claim is that several denied records dispatch exactly
// the approved bytes.
type authorityDispatch struct{}

var atdContractID = identifiers.Identifier("agent-evidence-observer/contract/authority-at-dispatch/v1")

func (authorityDispatch) Suite() string { return "authority-at-dispatch/v1" }

type atdVector struct {
	ID              string            `json:"id"`
	Path            string            `json:"path"`
	Files           map[string]string `json:"files"`
	Expected        scDecision        `json:"expected"`
	DispatchMatches bool              `json:"dispatchMatchesApproval"`
}

type atdHop struct {
	GrantID   string   `json:"grantId"`
	Scope     []string `json:"scope"`
	NotBefore string   `json:"notBefore"`
	ExpiresAt string   `json:"expiresAt"`
}

type atdRecord struct {
	ContractID   *string `json:"contractId"`
	DecisionTime string  `json:"decisionTime"`
	Approved     struct {
		Tool, Target  string
		PayloadSha256 string `json:"payloadSha256"`
	} `json:"approvedAction"`
	Dispatch struct {
		Tool, Target string
		PayloadFile  string `json:"payloadFile"`
	} `json:"dispatch"`
	Delegation []atdHop `json:"delegation"`
	Evidence   struct {
		// RawMessage keeps a missing member (Python's KeyError) apart from null
		// (unequal to any age, so a deny).
		AgeSeconds    json.RawMessage `json:"evidenceAgeSeconds"`
		MaxAgeSeconds any             `json:"maxAgeSeconds"`
		ObservedAt    string          `json:"observedAt"`
		RevokedGrants []struct {
			GrantID   string `json:"grantId"`
			RevokedAt string `json:"revokedAt"`
		} `json:"revokedGrants"`
	} `json:"authorityEvidence"`
}

// atdClock parses timestamps and keeps the first failure, so a record with one
// unparseable time is reported once rather than at every comparison.
type atdClock struct{ err error }

func (k *atdClock) at(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil && k.err == nil {
		k.err = fmt.Errorf("timestamp %q does not parse", value)
	}
	return parsed
}

func (authorityDispatch) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictDecode(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v atdVector
		if err := strictDecode(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = atdJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func atdJudgeMember(caseDir string, v atdVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	var record atdRecord
	if err := scReadJSON(caseDir, "record.json", &record); err != nil {
		return append(findings, err.Error())
	}
	dispatched, err := readIn(caseDir, record.Dispatch.PayloadFile)
	if err != nil {
		return append(findings, fmt.Sprintf("%s cannot be read: %v", record.Dispatch.PayloadFile, err))
	}
	matches := atdMatchesApproval(record, dispatched)
	if matches != v.DispatchMatches {
		findings = append(findings, fmt.Sprintf(
			"dispatch matches approval: %t, the manifest declares %t", matches, v.DispatchMatches))
	}
	got, err := atdDecide(record, matches)
	if err != nil {
		return append(findings, err.Error())
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

func atdMatchesApproval(r atdRecord, dispatched []byte) bool {
	return r.Dispatch.Tool == r.Approved.Tool && r.Dispatch.Target == r.Approved.Target &&
		sha(dispatched) == r.Approved.PayloadSha256
}

func atdDecide(r atdRecord, matches bool) (scDecision, error) {
	var clock atdClock
	decided := clock.at(r.DecisionTime)
	// total_seconds(): whole microseconds over 10**6, rounded once.
	age := float64(decided.Sub(clock.at(r.Evidence.ObservedAt)).Microseconds()) / 1e6
	inconsistent, stale, raises := atdAgeChecks(r.Evidence.AgeSeconds, r.Evidence.MaxAgeSeconds, age)
	checks := []struct {
		reason string
		fails  bool
	}{
		{"contract_id_missing", r.ContractID == nil},
		{"contract_id_unknown", r.ContractID != nil && identifiers.CanonicalIdentifier(*r.ContractID) != atdContractID},
		{"evidence_age_inconsistent", inconsistent},
		{"authority_evidence_stale", stale},
		{"grant_revoked", atdRevoked(r, decided, &clock)},
		{"grant_expired", atdExpired(r, decided, &clock)},
		{"scope_amplified", atdAmplified(r.Delegation)},
		{"dispatch_not_approved", !matches || len(r.Delegation) == 0 ||
			!slices.Contains(r.Delegation[len(r.Delegation)-1].Scope, r.Dispatch.Tool)},
	}
	if clock.err != nil {
		return scDecision{}, clock.err
	}
	for _, check := range checks {
		if err := raises[check.reason]; err != nil {
			return scDecision{}, err
		}
		if check.fails {
			return scDecision{"deny", check.reason}, nil
		}
	}
	return scDecision{"allow", "authorized"}, nil
}

// atdAgeChecks reads checks 3 and 4 as authoritydispatch.py does:
// evidence["evidenceAgeSeconds"] != age, then evidence["evidenceAgeSeconds"] >
// evidence["maxAgeSeconds"], numbers compared exactly whatever their kind and a
// bool as the int it is. raises holds, under a check's reason, the error where
// Python raises at that check: a missing evidenceAgeSeconds (KeyError) at check
// 3; a maxAgeSeconds missing (KeyError) or not a number (TypeError) at check 4,
// which Python reaches only when check 3 passed.
func atdAgeChecks(declaredRaw json.RawMessage, maxAge any, age float64) (inconsistent, stale bool, raises map[string]error) {
	raises = map[string]error{}
	if len(declaredRaw) == 0 {
		raises["evidence_age_inconsistent"] = fmt.Errorf("record.json authorityEvidence has no evidenceAgeSeconds")
		return false, false, raises
	}
	var declared any
	if err := strictDecode(declaredRaw, &declared); err != nil {
		raises["evidence_age_inconsistent"] = err
		return false, false, raises
	}
	d, isNumber := pyNumberOrBool(declared)
	if !isNumber {
		return true, false, raises // a str, None, list or dict is != a float
	}
	if c, ok := pyCompare(d, pyNum{f: age}); !ok || c != 0 {
		return true, false, raises
	}
	m, isNumber := pyNumberOrBool(maxAge)
	if !isNumber {
		raises["authority_evidence_stale"] = fmt.Errorf("record.json authorityEvidence.maxAgeSeconds is missing or not a number")
		return false, false, raises
	}
	c, ok := pyCompare(d, m)
	return false, ok && c > 0, raises
}

func atdRevoked(r atdRecord, decided time.Time, clock *atdClock) bool {
	revoked := false
	for _, entry := range r.Evidence.RevokedGrants {
		inChain := slices.ContainsFunc(r.Delegation, func(h atdHop) bool { return h.GrantID == entry.GrantID })
		revoked = revoked || (inChain && !clock.at(entry.RevokedAt).After(decided))
	}
	return revoked
}

func atdExpired(r atdRecord, decided time.Time, clock *atdClock) bool {
	expired := false
	for _, hop := range r.Delegation {
		expired = expired || decided.Before(clock.at(hop.NotBefore)) || !decided.Before(clock.at(hop.ExpiresAt))
	}
	return expired
}

func atdAmplified(hops []atdHop) bool {
	for i := 1; i < len(hops); i++ {
		for _, scope := range hops[i].Scope {
			if !slices.Contains(hops[i-1].Scope, scope) {
				return true
			}
		}
	}
	return false
}
