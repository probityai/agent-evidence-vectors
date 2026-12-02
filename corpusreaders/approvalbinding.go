package corpusreaders

import (
	"fmt"
	"math/big"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/probityai/agent-evidence-vectors/internal/identifiers"
)

func init() { register(approvalBinding{}) }

// approvalBinding judges corpora/vectors-approval-binding/. Each member is one record
// of an approval presented for a use and the payload bytes of the use. The
// reader derives each member's decision with the checks the Python reader
// applies, in the same order, and names the first one that fails:
//
//  1. the record carries contractId: contract_id_missing;
//  2. contractId is the approval-binding contract: contract_id_unknown;
//  3. the use's approvalId is the identifier of the approval being checked:
//     approval_not_cited;
//  4. the approval is one the server issued, its identifier being in
//     issuedApprovalIds: approval_not_issued;
//  5. no other presented approval shares the identifier with different
//     content: approval_id_ambiguous;
//  6. no other presented approval completes the same requestId under another
//     identifier: approval_request_completed_twice;
//  7. the approval's outcome is approved or approved-with-corrections:
//     approval_not_granted;
//  8. the record's enforcement is enforce: approval_not_enforced;
//  9. the identifier was not consumed already: approval_replayed;
//  10. every transition naming the approval carries the status proposed or
//     accepted; another status is refused, never read as not accepted:
//     transition_status_unknown;
//  11. no replacement accepted at or before the use has taken the approval's
//     place: approval_superseded;
//  12. a use that claims authorityForm renewed has a transition into this
//     approval accepted at or before the use: renewal_transition_missing;
//  13. that transition resolves exactly one presented predecessor, cites its
//     recorded decision, the successor's decision is distinct, and the bounds
//     are equal: renewal_binding_invalid;
//  14. the approval's keyId is the approver's trusted key or a key listed for
//     the approver in retiredKeys: key_not_bound;
//  15. a retired key signed the approval before the earliest retiredAt any
//     entry naming it gives: key_retired;
//  16. the use's principal is the approval's principal: principal_mismatch;
//  17. the use's event and phase are the approved ones: event_phase_mismatch;
//  18. the used tool, target and bytes are the approved ones: payload_mismatch;
//  19. usedAt is inside the approval's validity window:
//     approval_outside_validity;
//  20. the effect the use names is not CONSUMED or UNCERTAIN_CLOSE:
//     effect_already_closed;
//  21. the policy release lookup answered: comparison_unavailable;
//  22. the release was served at the decision time, allowing the grace period:
//     release_not_served_at_decision.
type approvalBinding struct{}

var abContractID = identifiers.Identifier("agent-evidence-vectors/contract/approval-binding/v1")

func (approvalBinding) Suite() string { return "approval-binding/v1" }

type abVector struct {
	ID         string            `json:"id"`
	Path       string            `json:"path"`
	Files      map[string]string `json:"files"`
	Expected   scDecision        `json:"expected"`
	UseMatches bool              `json:"useMatchesApproval"`
}

type abRecord struct {
	ContractID   *string          `json:"contractId"`
	DecisionTime string           `json:"decisionTime"`
	Approval     map[string]any   `json:"approval"`
	Presented    []map[string]any `json:"presentedApprovals"`
	Consumed     []string         `json:"consumedApprovalIds"`
	Issued       []string         `json:"issuedApprovalIds"`
	Enforcement  string           `json:"enforcement"`
	RetiredKeys  map[string][]struct {
		KeyID     string `json:"keyId"`
		RetiredAt string `json:"retiredAt"`
	} `json:"retiredKeys"`
	TrustedKeys map[string]string `json:"trustedKeys"`
	Use         map[string]string `json:"use"`
	Transitions []abTransition    `json:"transitions"`
	Effects     map[string]string `json:"effectRegistry"`
	Release     struct {
		FirstServedAt string `json:"firstServedAt"`
		LastServedAt  string `json:"lastServedAt"`
		GraceSeconds  any    `json:"graceSeconds"`
		Lookup        string `json:"lookup"`
	} `json:"policyRelease"`
}

// abTransition is one replacement the issuer recorded.
type abTransition struct {
	Mode                string `json:"mode"`
	Status              string `json:"status"`
	AcceptedAt          string `json:"acceptedAt"`
	PredecessorApproval string `json:"predecessorApprovalId"`
	PredecessorDecision string `json:"predecessorDecisionId"`
	SuccessorApproval   string `json:"successorApprovalId"`
	SuccessorDecision   string `json:"successorDecisionId"`
}

// abBoundFields are the fields a renewal holds equal. Validity limits are not
// among them: a renewal is a fresh grant with its own window.
var abBoundFields = []string{"event", "payloadSha256", "phase", "principal", "target", "tool"}

func (approvalBinding) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictDecode(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v abVector
		if err := strictDecode(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = abJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func abJudgeMember(caseDir string, v abVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	var record abRecord
	if err := scReadJSON(caseDir, "record.json", &record); err != nil {
		return append(findings, err.Error())
	}
	used, err := readIn(caseDir, record.Use["payloadFile"])
	if err != nil {
		return append(findings, fmt.Sprintf("%s cannot be read: %v", record.Use["payloadFile"], err))
	}
	matches := abMatches(record, used)
	if matches != v.UseMatches {
		findings = append(findings, fmt.Sprintf(
			"use matches approval: %t, the manifest declares %t", matches, v.UseMatches))
	}
	got, err := abDecide(record, matches)
	if err != nil {
		return append(findings, err.Error())
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

func abField(r abRecord, key string) string {
	value, _ := r.Approval[key].(string)
	return value
}

func abMatches(r abRecord, used []byte) bool {
	return r.Use["tool"] == abField(r, "tool") && r.Use["target"] == abField(r, "target") &&
		sha(used) == abField(r, "payloadSha256")
}

func abAmbiguous(r abRecord) bool {
	return slices.ContainsFunc(r.Presented, func(other map[string]any) bool {
		return other["approvalId"] == r.Approval["approvalId"] && !reflect.DeepEqual(other, r.Approval)
	})
}

// abSuperseded is whether an accepted replacement had taken the approval's
// place by the time of the use.
func abSuperseded(r abRecord, clock *atdClock) bool {
	usedAt := clock.at(r.Use["usedAt"])
	return slices.ContainsFunc(r.Transitions, func(t abTransition) bool {
		return t.Status == "accepted" && t.PredecessorApproval == abField(r, "approvalId") &&
			!clock.at(t.AcceptedAt).After(usedAt)
	})
}

// abAcceptedInto lists the transitions into the approval that had been
// accepted by the time of the use.
func abAcceptedInto(r abRecord, clock *atdClock) []abTransition {
	usedAt := clock.at(r.Use["usedAt"])
	var into []abTransition
	for _, t := range r.Transitions {
		if t.Status == "accepted" && t.SuccessorApproval == abField(r, "approvalId") &&
			!clock.at(t.AcceptedAt).After(usedAt) {
			into = append(into, t)
		}
	}
	return into
}

func abRenewed(r abRecord) bool { return r.Use["authorityForm"] == "renewed" }

// abBinds is whether one accepted transition binds the approval to a presented
// predecessor with a cited, distinct decision and equal bounds. Identical
// copies of the predecessor are one record; differing records under its
// identifier resolve to none, so the order of the list never picks one.
func abBinds(r abRecord, t abTransition) bool {
	var candidates []map[string]any
	for _, a := range r.Presented {
		if a["approvalId"] == t.PredecessorApproval && !slices.ContainsFunc(candidates, func(c map[string]any) bool {
			return reflect.DeepEqual(c, a)
		}) {
			candidates = append(candidates, a)
		}
	}
	decision, has := r.Approval["decisionId"].(string)
	if len(candidates) != 1 || t.Mode != "exclusive-replacement" || !has {
		return false
	}
	prior := candidates[0]
	if t.SuccessorDecision != decision || t.PredecessorDecision != prior["decisionId"] || decision == prior["decisionId"] {
		return false
	}
	return !slices.ContainsFunc(abBoundFields, func(f string) bool { return prior[f] != r.Approval[f] })
}

func abRenewalInvalid(r abRecord, clock *atdClock) bool {
	into := abAcceptedInto(r, clock)
	return abRenewed(r) && len(into) > 0 && !slices.ContainsFunc(into, func(t abTransition) bool { return abBinds(r, t) })
}

func abCompletedTwice(r abRecord) bool {
	return slices.ContainsFunc(r.Presented, func(other map[string]any) bool {
		return other["requestId"] == r.Approval["requestId"] && other["approvalId"] != r.Approval["approvalId"]
	})
}

// abRetiredAt is the earliest instant any retiredKeys entry naming the
// approval's key retires it, and whether one names it. Every entry is read, so
// a later entry that retires the key earlier is not hidden behind the first.
func abRetiredAt(r abRecord, clock *atdClock) (time.Time, bool) {
	var earliest time.Time
	found := false
	for _, entry := range r.RetiredKeys[abField(r, "approver")] {
		if entry.KeyID != abField(r, "keyId") {
			continue
		}
		if at := clock.at(entry.RetiredAt); !found || at.Before(earliest) {
			earliest, found = at, true
		}
	}
	return earliest, found
}

// abStatusUnknown is whether a transition naming the approval carries a status
// the contract does not define; such a status is refused, never read as not
// accepted.
func abStatusUnknown(r abRecord) bool {
	id := abField(r, "approvalId")
	return slices.ContainsFunc(r.Transitions, func(t abTransition) bool {
		return t.Status != "proposed" && t.Status != "accepted" &&
			(t.PredecessorApproval == id || t.SuccessorApproval == id)
	})
}

func abEffectClosed(r abRecord) bool {
	key, named := r.Use["effectKey"]
	state := r.Effects[key]
	return named && (state == "CONSUMED" || state == "UNCERTAIN_CLOSE")
}

func abDecide(r abRecord, matches bool) (scDecision, error) {
	var clock atdClock
	decided := clock.at(r.DecisionTime)
	usedAt := clock.at(r.Use["usedAt"])
	issued, expires := clock.at(abField(r, "issuedAt")), clock.at(abField(r, "expiresAt"))
	first, last := clock.at(r.Release.FirstServedAt), clock.at(r.Release.LastServedAt)
	served, servedErr := abServed(decided, first, last, r.Release.GraceSeconds)
	key, known := r.TrustedKeys[abField(r, "approver")]
	retiredInstant, retired := abRetiredAt(r, &clock)
	outcome := abField(r, "outcome")
	checks := []struct {
		reason string
		fails  bool
	}{
		{"contract_id_missing", r.ContractID == nil},
		{"contract_id_unknown", r.ContractID != nil && identifiers.CanonicalIdentifier(*r.ContractID) != abContractID},
		{"approval_not_cited", r.Use["approvalId"] != abField(r, "approvalId")},
		{"approval_not_issued", !slices.Contains(r.Issued, abField(r, "approvalId"))},
		{"approval_id_ambiguous", abAmbiguous(r)},
		{"approval_request_completed_twice", abCompletedTwice(r)},
		{"approval_not_granted", outcome != "approved" && outcome != "approved-with-corrections"},
		{"approval_not_enforced", r.Enforcement != "enforce"},
		{"approval_replayed", slices.Contains(r.Consumed, abField(r, "approvalId"))},
		{"transition_status_unknown", abStatusUnknown(r)},
		{"approval_superseded", abSuperseded(r, &clock)},
		{"renewal_transition_missing", abRenewed(r) && len(abAcceptedInto(r, &clock)) == 0},
		{"renewal_binding_invalid", abRenewalInvalid(r, &clock)},
		{"key_not_bound", (!known || key != abField(r, "keyId")) && !retired},
		{"key_retired", retired && !issued.Before(retiredInstant)},
		{"principal_mismatch", r.Use["principal"] != abField(r, "principal")},
		{"event_phase_mismatch", r.Use["event"] != abField(r, "event") || r.Use["phase"] != abField(r, "phase")},
		{"payload_mismatch", !matches},
		{"approval_outside_validity", usedAt.Before(issued) || !usedAt.Before(expires)},
		{"effect_already_closed", abEffectClosed(r)},
		{"comparison_unavailable", r.Release.Lookup != "ok"},
		{"release_not_served_at_decision", servedErr == nil && !served},
	}
	if clock.err != nil {
		return scDecision{}, clock.err
	}
	for _, check := range checks {
		if check.fails {
			return scDecision{"deny", check.reason}, nil
		}
	}
	// _served is the last check: Python raises its error only once every check
	// before it passed.
	if servedErr != nil {
		return scDecision{}, servedErr
	}
	return scDecision{"allow", "bound"}, nil
}

// abServed is approvalbinding.py's _served:
// first <= decided <= last + timedelta(seconds=graceSeconds). It returns an
// error where CPython raises: timedelta()'s TypeError or OverflowError before
// any comparison, and the OverflowError of last + grace outside datetime's
// years 1 to 9999, which the chained comparison reaches only when
// first <= decided.
func abServed(decided, first, last time.Time, graceSeconds any) (bool, error) {
	grace, ok := pyTimedeltaMicroseconds(graceSeconds)
	if !ok {
		return false, fmt.Errorf("record.json policyRelease.graceSeconds is not a timedelta's seconds")
	}
	if decided.Before(first) {
		return false, nil
	}
	graceNanos := new(big.Int).Mul(grace, big.NewInt(1000))
	_, offset := last.Zone()
	wall := new(big.Int).Add(abNanos(last, offset), graceNanos)
	if wall.Cmp(abDatetimeMin) < 0 || wall.Cmp(abDatetimeMax) > 0 {
		return false, fmt.Errorf("record.json policyRelease: lastServedAt + graceSeconds is outside datetime's range")
	}
	limit := new(big.Int).Add(abNanos(last, 0), graceNanos)
	return abNanos(decided, 0).Cmp(limit) <= 0, nil
}

// abNanos is t in nanoseconds from the Unix epoch, offset seconds added for a
// wall-clock reading; Unix() keeps years 1 to 9999 where UnixNano overflows.
func abNanos(t time.Time, offset int) *big.Int {
	n := new(big.Int).Mul(big.NewInt(t.Unix()+int64(offset)), big.NewInt(1_000_000_000))
	return n.Add(n, big.NewInt(int64(t.Nanosecond())))
}

var (
	abDatetimeMin = abNanos(time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), 0)
	abDatetimeMax = abNanos(time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC), 0)
)
