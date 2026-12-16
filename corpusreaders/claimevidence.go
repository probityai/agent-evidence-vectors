package corpusreaders

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"

	"github.com/probityai/agent-evidence-vectors/aee"
	"github.com/probityai/agent-evidence-vectors/internal/identifiers"
)

func init() { register(claimEvidence{}) }

// claimEvidence judges corpora/vectors-claim-evidence/. Each member is one order sent in
// several attempts, or one read handed along a roster of participants, and the reader
// answers every claim of it on that claim's own evidence, as the Python reader does:
//
//   - receipt, reply_signatures, reply_attribution and original_attribution of an exchange;
//   - handoff_history, decision and read of a delegated read.
//
// Missing evidence makes a claim incomplete (unknown for the read), and evidence that fails
// its signature or names something else makes it refused. The reason names the first claim
// with the worst state and its fault: missing, invalid or mismatch.
type claimEvidence struct{}

func (claimEvidence) Suite() string { return "claim-evidence/v1" }

var (
	ceContractID = identifiers.Identifier("agent-evidence-vectors/predicate/v1/claim-evidence")
	ceName       = regexp.MustCompile(`^[a-z0-9][a-z0-9/-]*$`)
	ceHex        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const (
	ceMissing  = "missing"
	ceInvalid  = "invalid"
	ceMismatch = "mismatch"
)

type ceAnswer struct {
	Claims   map[string]string `json:"claims"`
	Decision string            `json:"decision"`
	Reason   string            `json:"reason"`
}

type ceVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected ceAnswer          `json:"expected"`
	Retained struct {
		Kind string `json:"kind"`
	} `json:"retained"`
}

type (
	ceObject = map[string]any
	ceRule   func(any) bool
	ceRules  map[string]ceRule
	ceFault  struct{ claim, fault string }
)

func (claimEvidence) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v ceVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = ceJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func ceJudgeMember(caseDir string, v ceVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	var record ceObject
	if err := scReadJSON(caseDir, "record.json", &record); err != nil {
		return append(findings, err.Error())
	}
	if record["kind"] != v.Retained.Kind {
		findings = append(findings, "retained fields: the record gives something other than the manifest declares")
	}
	if got := ceJudge(record); !reflect.DeepEqual(got, v.Expected) {
		findings = append(findings, fmt.Sprintf("derived %s/%s %v, the manifest declares %s/%s %v",
			got.Decision, got.Reason, got.Claims, v.Expected.Decision, v.Expected.Reason, v.Expected.Claims))
	}
	return findings
}

// The accepted shape: exactly the members a kind names, every name in one small alphabet.

func ceIsName(v any) bool { s, ok := v.(string); return ok && ceName.MatchString(s) }
func ceIsHex(v any) bool  { s, ok := v.(string); return ok && ceHex.MatchString(s) }
func ceAny(any) bool      { return true }

func ceIs(words ...string) ceRule {
	return func(v any) bool {
		for _, word := range words {
			if v == word {
				return true
			}
		}
		return false
	}
}

func ceOctets(size int) ceRule {
	return func(v any) bool {
		s, ok := v.(string)
		raw, err := decodeCanonical(base64.StdEncoding, s)
		return ok && err == nil && len(raw) == size
	}
}

func ceNames(v any) bool {
	list, ok := v.([]any)
	seen := map[any]bool{}
	for _, item := range list {
		if !ceIsName(item) || seen[item] {
			return false
		}
		seen[item] = true
	}
	return ok
}

func (rules ceRules) shaped(v any) bool {
	object, ok := v.(ceObject)
	if !ok || len(object) != len(rules) {
		return false
	}
	for name, rule := range rules {
		if value, present := object[name]; !present || !rule(value) {
			return false
		}
	}
	return true
}

func (rules ceRules) wire(v any) bool {
	return ceRules{"claims": rules.shaped, "sig": ceOctets(ed25519.SignatureSize)}.shaped(v)
}

func (rules ceRules) optional(v any) bool { return v == nil || rules.wire(v) }

func ceEvery(rule ceRule) ceRule {
	return func(v any) bool {
		list, ok := v.([]any)
		for _, item := range list {
			if !rule(item) {
				return false
			}
		}
		return ok
	}
}

var (
	ceRequest = ceRules{"attemptId": ceIsName, "op": ceIs("submit", "lookup"), "orderId": ceIsName}
	ceReply   = ceRules{"orderId": ceIsName, "receiptDigest": ceIsHex, "requestDigest": ceIsHex}
	ceAttempt = ceRules{"reply": ceReply.optional, "request": ceRequest.shaped}
	ceShapes  = map[string]ceRules{
		"exchange": {
			"contractId": ceAny, "keys": ceAny, "kind": ceIsName, "recordId": ceIsName,
			"attempts": ceEvery(ceAttempt.shaped), "commit": ceReply.optional, "orderId": ceIsName,
			"receipt": ceRules{"orderId": ceIsName, "ticket": ceIsName}.optional,
		},
		"delegated-read": {
			"contractId": ceAny, "keys": ceAny, "kind": ceIsName, "recordId": ceIsName,
			"participants": ceNames,
			"request":      ceRules{"object": ceIsName, "requestId": ceIsName, "verb": ceIs("get")}.shaped,
			"handoffs":     ceEvery(ceRules{"from": ceIsName, "requestDigest": ceIsHex, "to": ceIsName}.wire),
			"decision":     ceRules{"outcome": ceIs("allow"), "permitted": ceNames, "requestDigest": ceIsHex}.optional,
			"readRecord":   ceRules{"reader": ceIsName, "requestDigest": ceIsHex}.optional,
		},
	}
)

func ceWellFormed(record ceObject) bool {
	kind, _ := record["kind"].(string)
	rules, known := ceShapes[kind]
	if !known || !rules.shaped(record) {
		return false
	}
	signers := []any{"owner"}
	if kind == "exchange" {
		ids := []any{}
		for _, a := range record["attempts"].([]any) {
			ids = append(ids, a.(ceObject)["request"].(ceObject)["attemptId"])
		}
		if len(ids) == 0 || !ceNames(ids) {
			return false
		}
	} else {
		roster := record["participants"].([]any)
		signers = append([]any{"gateway", "backend"}, roster...)
		if len(roster) < 2 || !ceNames(signers) {
			return false
		}
	}
	keys := ceRules{}
	for _, signer := range signers {
		keys[signer.(string)] = ceOctets(ed25519.PublicKeySize)
	}
	return keys.shaped(record["keys"])
}

// ceCanonical is the RFC 8785 form of a value the shape rules admitted, so it holds only
// objects, arrays and strings of one ASCII alphabet, and encoding it cannot fail.
func ceCanonical(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	canonical, err := aee.Canonicalize(raw)
	if err != nil {
		return nil
	}
	return canonical
}

func ceDigest(v any) string { return sha(ceCanonical(v)) }

// ceOne is the fault of a claim that rests on one signed record with these members.
func ceOne(wire any, kind string, key any, expected ceObject) string {
	record, ok := wire.(ceObject)
	if !ok {
		return ceMissing
	}
	public, errKey := decodeCanonical(base64.StdEncoding, key.(string))
	sig, errSig := decodeCanonical(base64.StdEncoding, record["sig"].(string))
	message := append([]byte(ceContractID+"#"+kind+"\x00"), ceCanonical(record["claims"])...)
	if errKey != nil || errSig != nil || !ed25519.Verify(public, message, sig) {
		return ceInvalid
	}
	claims := record["claims"].(ceObject)
	for name, value := range expected {
		if !reflect.DeepEqual(claims[name], value) {
			return ceMismatch
		}
	}
	return ""
}

func ceExchange(r ceObject) []ceFault {
	key, attempts := r["keys"].(ceObject)["owner"], r["attempts"].([]any)
	names := ceObject{"orderId": r["orderId"]}
	receipt := ceOne(r["receipt"], "receipt", key, names)
	if receipt == "" {
		names["receiptDigest"] = ceDigest(r["receipt"])
	}
	original := ceOne(r["commit"], "commit", key, names)
	seen, named := map[string]bool{}, any(nil)
	for _, item := range attempts {
		attempt := item.(ceObject)
		request := ceDigest(attempt["request"])
		if original == "" && r["commit"].(ceObject)["claims"].(ceObject)["requestDigest"] == request {
			named = attempt["request"].(ceObject)["op"]
		}
		if attempt["reply"] != nil {
			expected := ceObject{"requestDigest": request}
			for name, value := range names {
				expected[name] = value
			}
			seen[ceOne(attempt["reply"], "reply", key, expected)] = true
		}
	}
	if original == "" && (receipt != "" || named == nil) {
		original = ceMissing
	} else if original == "" && named != "submit" {
		original = ceMismatch
	}
	signatures := ""
	if len(seen) == 0 {
		signatures = ceMissing
	} else if seen[ceInvalid] {
		signatures = ceInvalid
	}
	attribution := ""
	if seen[ceMismatch] {
		attribution = ceMismatch
	} else if signatures != "" {
		attribution = ceMissing
	}
	return []ceFault{{"receipt", receipt}, {"reply_signatures", signatures},
		{"reply_attribution", attribution}, {"original_attribution", original}}
}

// ceHistory asks for a receipt of every neighbouring pair of the roster, signed by the one
// who received.
func ceHistory(r ceObject, request string) string {
	roster, keys := r["participants"].([]any), r["keys"].(ceObject)
	due, have := map[[2]any]bool{}, map[[2]any]bool{}
	for i := 1; i < len(roster); i++ {
		due[[2]any{roster[i-1], roster[i]}] = true
	}
	handoffs := r["handoffs"].([]any)
	for _, wire := range handoffs {
		claims := wire.(ceObject)["claims"].(ceObject)
		pair := [2]any{claims["from"], claims["to"]}
		if !due[pair] {
			return ceMismatch
		}
		have[pair] = true
	}
	seen := map[string]bool{}
	for _, wire := range handoffs {
		to := wire.(ceObject)["claims"].(ceObject)["to"].(string)
		seen[ceOne(wire, "handoff", keys[to], ceObject{"requestDigest": request})] = true
	}
	switch {
	case seen[ceInvalid]:
		return ceInvalid
	case seen[ceMismatch]:
		return ceMismatch
	case len(have) != len(due):
		return ceMissing
	}
	return ""
}

func ceDelegatedRead(r ceObject) []ceFault {
	keys, roster, request := r["keys"].(ceObject), r["participants"].([]any), ceDigest(r["request"])
	return []ceFault{
		{"handoff_history", ceHistory(r, request)},
		{"decision", ceOne(r["decision"], "decision", keys["gateway"],
			ceObject{"permitted": roster, "requestDigest": request})},
		{"read", ceOne(r["readRecord"], "read", keys["backend"],
			ceObject{"reader": roster[len(roster)-1], "requestDigest": request})},
	}
}

func ceJudge(record ceObject) ceAnswer {
	contract, present := record["contractId"]
	text, _ := contract.(string)
	reason := ""
	switch {
	case !present:
		reason = "contract_id_missing"
	case identifiers.CanonicalIdentifier(text) != ceContractID:
		reason = "contract_id_unknown"
	case !ceWellFormed(record):
		reason = "record_malformed"
	}
	if reason != "" {
		return ceAnswer{Claims: map[string]string{}, Decision: "refused", Reason: reason}
	}
	faults := ceDelegatedRead
	if record["kind"] == "exchange" {
		faults = ceExchange
	}
	answer := ceAnswer{Claims: map[string]string{}, Decision: "verified", Reason: "every_claim_established"}
	for _, f := range faults(record) {
		state, decision := "established", answer.Decision
		switch {
		case f.fault == ceMissing && f.claim == "read":
			state, decision = "unknown", "incomplete"
		case f.fault == ceMissing:
			state, decision = "incomplete", "incomplete"
		case f.fault != "":
			state, decision = "refused", "refused"
		}
		answer.Claims[f.claim] = state
		if f.fault != "" && (answer.Decision == "verified" || answer.Decision == "incomplete" && decision == "refused") {
			answer.Decision, answer.Reason = decision, f.claim+"_"+f.fault
		}
	}
	return answer
}
