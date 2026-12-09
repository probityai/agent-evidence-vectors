package corpusreaders

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func init() { register(x402IdentityUseCases{}) }

// x402IdentityUseCases judges corpora/vectors-x402-identity-wg-use-cases/: three use
// cases of the x402 identity working group (issues 8, 13 and 25), each a record a
// relying party keeps. A member is refused when the evidence it carries contradicts
// the use case, indeterminate when evidence the use case needs is absent, and
// accepted otherwise. The rules and their order are those of
// packaging/agent_evidence_vectors/x402identityusecases.py. The authority rules of
// the order kind are decided by the authority-at-dispatch reader (atdDecide), which
// is called on the member's authority.json rather than repeated.
type x402IdentityUseCases struct{}

func (x402IdentityUseCases) Suite() string { return "x402-identity-wg-use-cases/v1" }

var xiIndeterminate = map[string]bool{
	"decision_field_missing":            true,
	"key_history_absent":                true,
	"chain_link_validity_missing":       true,
	"identity_claim_issuer_signed_only": true,
	"completeness_commitment_absent":    true,
	"legal_identity_unresolved":         true,
}

var xiAcceptReason = map[string]string{
	"accountability-pair":      "pair_joins",
	"authority-at-transaction": "authority_held_at_transaction",
	"demonstration":            "demonstration_holds",
}

type xiRule struct {
	code  string
	fires func(caseDir string, record any) bool
}

func xiPresent(v any) bool {
	switch value := v.(type) {
	case nil:
		return false
	case string:
		return value != ""
	case []any:
		return len(value) > 0
	case map[string]any:
		return len(value) > 0
	}
	return true
}

func xiTime(v any) (time.Time, bool) {
	text := rlStr(v)
	if text == "" {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339, text)
	return parsed, err == nil
}

// xiAfter reports whether later is a time after earlier; an absent time is never after.
func xiAfter(later, earlier any) bool {
	l, okL := xiTime(later)
	e, okE := xiTime(earlier)
	return okL && okE && l.After(e)
}

func xiWithout(record map[string]any, key string) map[string]any {
	out := map[string]any{}
	for k, v := range record {
		if k != key {
			out[k] = v
		}
	}
	return out
}

func xiDigestMismatch(record map[string]any) bool {
	declared, _ := record["digest"].(string)
	return declared == "" || declared != rlDigest(xiWithout(record, "digest"))
}

var xiDecisionFields = []string{
	"attestation.jti", "attestation.keyId", "revocationState.listVersion",
	"revocationState.checkedAt", "policy.version", "policy.runningState", "decision", "actionTime",
}

func xiPair() []xiRule {
	decision := func(r any) map[string]any { return rlMap(rlGet(r, "decisionRecord")) }
	settlement := func(r any) map[string]any { return rlMap(rlGet(r, "settlementRecord")) }
	return []xiRule{
		{"record_digest_mismatch", func(_ string, r any) bool {
			return xiDigestMismatch(decision(r)) || xiDigestMismatch(settlement(r))
		}},
		{"attestation_not_shared", func(_ string, r any) bool {
			before, after := rlGet(decision(r), "attestation"), rlGet(settlement(r), "attestation")
			return xiPresent(before) && xiPresent(after) && !x4Eq(before, after)
		}},
		{"status_read_after_transaction", func(_ string, r any) bool {
			return xiAfter(rlGet(decision(r), "revocationState.checkedAt"), rlGet(decision(r), "actionTime"))
		}},
		{"decision_field_missing", func(_ string, r any) bool {
			for _, path := range xiDecisionFields {
				if !xiPresent(rlGet(decision(r), path)) {
					return true
				}
			}
			return !xiPresent(rlGet(settlement(r), "attestation"))
		}},
	}
}

// xiAuthority reads the member's authority.json as a generic value; a file that
// cannot be read gives nil, which no rule treats as evidence.
func xiAuthority(caseDir string) any {
	body, err := readIn(caseDir, "authority.json")
	if err != nil {
		return nil
	}
	value, err := decodeJSONNumbers(body)
	if err != nil {
		return nil
	}
	return value
}

func xiDispatchDecision(caseDir string) (scDecision, error) {
	var record atdRecord
	if err := scReadJSON(caseDir, "authority.json", &record); err != nil {
		return scDecision{}, err
	}
	dispatched, err := readIn(caseDir, record.Dispatch.PayloadFile)
	if err != nil {
		return scDecision{}, fmt.Errorf("%s cannot be read: %w", record.Dispatch.PayloadFile, err)
	}
	return atdDecide(record, atdMatchesApproval(record, dispatched))
}

func xiOrder() []xiRule {
	return []xiRule{
		{"status_read_after_transaction", func(dir string, r any) bool {
			authority := xiAuthority(dir)
			when := rlGet(authority, "decisionTime")
			if xiAfter(rlGet(authority, "authorityEvidence.observedAt"), when) {
				return true
			}
			for _, link := range rlList(rlGet(r, "links")) {
				if xiAfter(rlGet(link, "verifiedAt"), when) {
					return true
				}
			}
			return false
		}},
		// The authority-at-dispatch checks run here (see decide).
		{"authorizer_left_before_transaction", func(dir string, r any) bool {
			ended := rlGet(r, "employment.endedAt")
			return xiPresent(ended) && !xiAfter(ended, rlGet(xiAuthority(dir), "decisionTime"))
		}},
		{"chain_root_not_business", func(dir string, _ any) bool {
			hops := rlList(rlGet(xiAuthority(dir), "delegation"))
			if len(hops) < 2 {
				return true
			}
			business, person := rlStr(rlGet(hops[0], "grantor")), rlStr(rlGet(hops[0], "grantee"))
			agent := rlStr(rlGet(hops[len(hops)-1], "grantee"))
			return !(strings.HasPrefix(business, "business:") && strings.HasPrefix(person, "person:") &&
				strings.HasPrefix(agent, "agent:") && business != person && person != agent &&
				business != agent && rlStr(rlGet(hops[1], "grantor")) == person)
		}},
		{"key_not_valid_at_signing", func(_ string, r any) bool {
			keys := rlMap(rlGet(r, "keys"))
			for _, signature := range rlList(rlGet(r, "signatures")) {
				window := rlMap(keys[rlStr(rlGet(signature, "keyId"))])
				if len(window) == 0 {
					continue
				}
				signed := rlGet(signature, "signedAt")
				if xiAfter(window["validFrom"], signed) || !xiAfter(window["validUntil"], signed) {
					return true
				}
			}
			return false
		}},
		{"key_history_absent", func(_ string, r any) bool {
			keys := rlMap(rlGet(r, "keys"))
			for _, signature := range rlList(rlGet(r, "signatures")) {
				if _, ok := keys[rlStr(rlGet(signature, "keyId"))]; !ok {
					return true
				}
			}
			return false
		}},
		{"chain_link_validity_missing", func(dir string, r any) bool {
			verified := map[string]bool{}
			for _, link := range rlList(rlGet(r, "links")) {
				if xiPresent(rlGet(link, "verifiedAt")) {
					verified[rlStr(rlGet(link, "grantId"))] = true
				}
			}
			for _, hop := range rlList(rlGet(xiAuthority(dir), "delegation")) {
				if !verified[rlStr(rlGet(hop, "grantId"))] {
					return true
				}
			}
			return false
		}},
	}
}

func xiDemonstration() []xiRule {
	claims := func(r any) []any { return rlList(rlGet(r, "claims")) }
	return []xiRule{
		{"status_read_after_transaction", func(_ string, r any) bool {
			for _, claim := range claims(r) {
				if xiAfter(rlGet(claim, "observedAt"), rlGet(r, "transactionTime")) {
					return true
				}
			}
			return false
		}},
		{"completeness_committed_by_party", func(_ string, r any) bool {
			done := rlGet(r, "completeness")
			return rlTrue(rlGet(done, "claimed")) && x4HasKey(rlGet(done, "parties"), rlGet(done, "committedBy"))
		}},
		{"binding_basis_unmarked", func(_ string, r any) bool {
			legal := rlGet(r, "accountable.legalIdentity")
			basis := rlStr(rlGet(legal, "basis"))
			return xiPresent(legal) && basis != "verified" && basis != "declared"
		}},
		{"identity_claim_issuer_signed_only", func(_ string, r any) bool {
			for _, claim := range claims(r) {
				others := false
				for _, party := range rlList(rlGet(claim, "corroboratedBy")) {
					others = others || !x4Eq(party, rlGet(claim, "assertedBy"))
				}
				if !others {
					return true
				}
			}
			return false
		}},
		{"completeness_commitment_absent", func(_ string, r any) bool {
			done := rlGet(r, "completeness")
			return rlTrue(rlGet(done, "claimed")) && !xiPresent(rlGet(done, "committedBy"))
		}},
		{"legal_identity_unresolved", func(_ string, r any) bool {
			return !xiPresent(rlGet(r, "accountable.legalIdentity.name"))
		}},
	}
}

func xiRules(kind string) ([]xiRule, bool) {
	switch kind {
	case "accountability-pair":
		return xiPair(), true
	case "authority-at-transaction":
		return xiOrder(), true
	case "demonstration":
		return xiDemonstration(), true
	}
	return nil, false
}

func xiDecide(caseDir string, record any) (rlExpected, error) {
	kind := rlStr(rlGet(record, "kind"))
	rules, known := xiRules(kind)
	if !known {
		return rlExpected{Decision: "rejected", Reason: "kind_unknown"}, nil
	}
	for _, rule := range rules {
		if rule.fires(caseDir, record) {
			if xiIndeterminate[rule.code] {
				return rlExpected{Decision: "indeterminate", Reason: rule.code}, nil
			}
			return rlExpected{Decision: "rejected", Reason: rule.code}, nil
		}
		if kind == "authority-at-transaction" && rule.code == "status_read_after_transaction" {
			got, err := xiDispatchDecision(caseDir)
			if err != nil {
				return rlExpected{}, err
			}
			if got.Decision != "allow" {
				return rlExpected{Decision: "rejected", Reason: got.Reason}, nil
			}
		}
	}
	return rlExpected{Decision: "accepted", Reason: xiAcceptReason[kind]}, nil
}

func (x402IdentityUseCases) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	var vectors []rlVector
	accepted := map[string]bool{}
	for _, entry := range manifest.Vectors {
		var v rlVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		accepted[v.ID] = v.Expected.Decision == "accepted"
		vectors = append(vectors, v)
	}
	for _, v := range vectors {
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = xiJudgeMember(filepath.Join(dir, v.Path), v)
		if v.Expected.Decision != "accepted" && !accepted[v.Twin] {
			member.Findings = append(member.Findings, "a rejected or indeterminate member must name an accepted twin")
		}
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func xiJudgeMember(caseDir string, v rlVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	body, err := readIn(caseDir, "case.json")
	if err != nil {
		return append(findings, "case.json cannot be read: "+err.Error())
	}
	record, err := decodeJSONNumbers(body)
	if err != nil {
		return append(findings, "case.json does not parse: "+err.Error())
	}
	got, err := xiDecide(caseDir, record)
	if err != nil {
		return append(findings, err.Error())
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	if !slices.Contains([]string{"accountability-pair", "authority-at-transaction", "demonstration"},
		rlStr(rlGet(record, "kind"))) {
		findings = append(findings, "case.json names a kind this reader does not know")
	}
	return findings
}
