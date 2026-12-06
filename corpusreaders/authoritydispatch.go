package corpusreaders

import (
	"fmt"
	"path/filepath"
	"regexp"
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
//  5. a record with a restore member consulted its authority evidence at or
//     after restore.restoredAt, and a member that does not show when the restore
//     happened fails too: restore_authority_not_rechecked;
//  6. no grant in the chain was revoked at or before the decision:
//     grant_revoked;
//  7. the decision falls inside every grant's window: grant_expired;
//  8. each hop's scope is a subset of the hop before: scope_amplified;
//  9. the dispatched tool, target and bytes are the approved ones and the tool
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
		Tool          string `json:"tool"`
		Target        string `json:"target"`
		PayloadSha256 string `json:"payloadSha256"`
	} `json:"approvedAction"`
	Dispatch struct {
		Tool        string `json:"tool"`
		Target      string `json:"target"`
		PayloadFile string `json:"payloadFile"`
	} `json:"dispatch"`
	Delegation []atdHop `json:"delegation"`
	Evidence   struct {
		AgeSeconds    float64 `json:"evidenceAgeSeconds"`
		MaxAgeSeconds float64 `json:"maxAgeSeconds"`
		ObservedAt    string  `json:"observedAt"`
		RevokedGrants []struct {
			GrantID   string `json:"grantId"`
			RevokedAt string `json:"revokedAt"`
		} `json:"revokedGrants"`
	} `json:"authorityEvidence"`
}

// atdRestoreNotRechecked judges the record's restore member, read from its bytes
// under its exact name. A record with the member passes only when it shows when the
// restore happened and the evidence was observed at or after that instant; null,
// or a block that does not say, is not a block that passed.
func atdRestoreNotRechecked(raw []byte, observedAt string) bool {
	record, _ := objectOf(raw)
	member, present := record["restore"]
	if !present {
		return false
	}
	block, _ := objectOf(member)
	text, _ := stringOf(block["restoredAt"])
	restored, restoredReads := atdParse(text)
	observed, observedReads := atdParse(observedAt)
	return !restoredReads || !observedReads || observed.Before(restored)
}

// atdClock parses timestamps and keeps the first failure, so a record with one
// unparseable time is reported once rather than at every comparison.
type atdClock struct{ err error }

// atdInstant is the one timestamp grammar both readers hold: RFC 3339 with an
// uppercase T and Z, a colon in the offset, at most six fraction digits, a year
// from 0001 to 9999, which is what a Python datetime can hold, and each field in
// its range. The ranges are the grammar's, not a parser's: CPython 3.14 reads
// T24:00:00 as the next midnight, which 3.13 and time.Parse refuse.
var atdInstant = regexp.MustCompile(`^(000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])` +
	`T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,6})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func atdParse(value string) (time.Time, bool) {
	if !atdInstant.MatchString(value) {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339, value)
	return parsed, err == nil
}

func (k *atdClock) at(value string) time.Time {
	parsed, ok := atdParse(value)
	if !ok && k.err == nil {
		k.err = fmt.Errorf("timestamp %q does not parse", value)
	}
	return parsed
}

func (authorityDispatch) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v atdVector
		if err := strictUnmarshal(entry, &v); err != nil {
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
	body, err := readIn(caseDir, "record.json")
	if err != nil {
		return append(findings, fmt.Sprintf("record.json cannot be read: %v", err))
	}
	record, err := atdRead(body)
	if err != nil {
		return append(findings, fmt.Sprintf("record.json does not parse: %v", err))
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
	got, err := atdDecide(record, matches, atdRestoreNotRechecked(body, record.Evidence.ObservedAt))
	if err != nil {
		return append(findings, err.Error())
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

// atdRead reads one record under the record grammar both languages share
// (readRecord), errNotIJSON included: this corpus has no reason for such a record,
// so it holds no decision. Only then is it read into the members the checks use,
// each by its exact name (exactUnmarshal), as the Python reader reads them.
func atdRead(body []byte) (atdRecord, error) {
	var record atdRecord
	if err := readRecord(body); err != nil {
		return record, err
	}
	err := exactUnmarshal(body, &record)
	return record, err
}

func atdMatchesApproval(r atdRecord, dispatched []byte) bool {
	return r.Dispatch.Tool == r.Approved.Tool && r.Dispatch.Target == r.Approved.Target &&
		sha(dispatched) == r.Approved.PayloadSha256
}

// atdDecide runs the checks in order and stops at the first that fails. A check
// reads its timestamps only when it runs, and one that does not parse ends the
// record with no decision there, as the Python reader's lazy checks do: a record
// with no contractId and an unreadable observedAt is denied as contract_id_missing
// by both, never denied by one and undecided by the other.
func atdDecide(r atdRecord, matches, restoreUnchecked bool) (scDecision, error) {
	var clock atdClock
	decided := func() time.Time { return clock.at(r.DecisionTime) }
	checks := []struct {
		reason string
		fails  func() bool
	}{
		{"contract_id_missing", func() bool { return r.ContractID == nil }},
		{"contract_id_unknown", func() bool {
			return r.ContractID != nil && identifiers.CanonicalIdentifier(*r.ContractID) != atdContractID
		}},
		{"evidence_age_inconsistent", func() bool {
			return r.Evidence.AgeSeconds != decided().Sub(clock.at(r.Evidence.ObservedAt)).Seconds()
		}},
		{"authority_evidence_stale", func() bool { return r.Evidence.AgeSeconds > r.Evidence.MaxAgeSeconds }},
		{"restore_authority_not_rechecked", func() bool { return restoreUnchecked }},
		{"grant_revoked", func() bool { return atdRevoked(r, decided(), &clock) }},
		{"grant_expired", func() bool { return atdExpired(r, decided(), &clock) }},
		{"scope_amplified", func() bool { return atdAmplified(r.Delegation) }},
		{"dispatch_not_approved", func() bool {
			return !matches || len(r.Delegation) == 0 ||
				!slices.Contains(r.Delegation[len(r.Delegation)-1].Scope, r.Dispatch.Tool)
		}},
	}
	for _, check := range checks {
		fails := check.fails()
		if clock.err != nil {
			return scDecision{}, clock.err
		}
		if fails {
			return scDecision{"deny", check.reason}, nil
		}
	}
	return scDecision{"allow", "authorized"}, nil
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
