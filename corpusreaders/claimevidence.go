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
	cleContractID = identifiers.Identifier(cleSigningDomain)
	cleName       = regexp.MustCompile(`^[a-z0-9][a-z0-9/-]*$`)
	cleHex        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// cleSigningDomain names the contract by its path alone, so moving the host the identifier
// is written under leaves every signature valid.
const cleSigningDomain = "agent-evidence-vectors/predicate/v1/claim-evidence"

const (
	cleMissing  = "missing"
	cleInvalid  = "invalid"
	cleMismatch = "mismatch"
)

type cleAnswer struct {
	Claims   map[string]string `json:"claims"`
	Decision string            `json:"decision"`
	Reason   string            `json:"reason"`
}

type cleVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected cleAnswer         `json:"expected"`
	Retained struct {
		Kind string `json:"kind"`
	} `json:"retained"`
}

type (
	cleObject = map[string]any
	cleRule   func(any) bool
	cleRules  map[string]cleRule
	cleFault  struct{ claim, fault string }
)

func (claimEvidence) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v cleVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = cleJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func cleJudgeMember(caseDir string, v cleVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	body, err := readIn(caseDir, "record.json")
	if err != nil {
		return append(findings, fmt.Sprintf("record.json cannot be read: %v", err))
	}
	value, err := decodeStrictJSON(body)
	if err != nil {
		return append(findings, fmt.Sprintf("record.json does not parse: %v", err))
	}
	record, _ := value.(cleObject) // any other value names no contract, as an empty record does
	if record["kind"] != v.Retained.Kind {
		findings = append(findings, "retained fields: the record gives something other than the manifest declares")
	}
	if got := cleJudge(record); !reflect.DeepEqual(got, v.Expected) {
		findings = append(findings, fmt.Sprintf("derived %s/%s %v, the manifest declares %s/%s %v",
			got.Decision, got.Reason, got.Claims, v.Expected.Decision, v.Expected.Reason, v.Expected.Claims))
	}
	return findings
}

// The accepted shape: exactly the members a kind names, every name in one small alphabet.

func cleIsName(v any) bool { s, ok := v.(string); return ok && cleName.MatchString(s) }
func cleIsHex(v any) bool  { s, ok := v.(string); return ok && cleHex.MatchString(s) }
func cleAny(any) bool      { return true }

func cleIs(words ...string) cleRule {
	return func(v any) bool {
		for _, word := range words {
			if v == word {
				return true
			}
		}
		return false
	}
}

func cleOctets(size int) cleRule {
	return func(v any) bool {
		s, ok := v.(string)
		raw, err := decodeCanonical(base64.StdEncoding, s)
		return ok && err == nil && len(raw) == size
	}
}

func cleNames(v any) bool {
	list, ok := v.([]any)
	seen := map[any]bool{}
	for _, item := range list {
		if !cleIsName(item) || seen[item] {
			return false
		}
		seen[item] = true
	}
	return ok
}

func (rules cleRules) shaped(v any) bool {
	object, ok := v.(cleObject)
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

func (rules cleRules) wire(v any) bool {
	return cleRules{"claims": rules.shaped, "sig": cleOctets(ed25519.SignatureSize)}.shaped(v)
}

func (rules cleRules) optional(v any) bool { return v == nil || rules.wire(v) }

func cleEvery(rule cleRule) cleRule {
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
	cleRequest = cleRules{"attemptId": cleIsName, "op": cleIs("submit", "lookup"), "orderId": cleIsName}
	// cleDigestOnly is a request kept without its body. Nothing signed says which attempt the
	// digest belongs to or what it asked for, so no attribution claim rests on it.
	cleDigestOnly = cleRules{"attemptId": cleIsName, "requestDigest": cleIsHex}
	cleReply      = cleRules{"orderId": cleIsName, "receiptDigest": cleIsHex, "requestDigest": cleIsHex}
	cleAttempt    = cleRules{"reply": cleReply.optional, "request": func(v any) bool {
		return cleRequest.shaped(v) || cleDigestOnly.shaped(v)
	}}
	cleShapes = map[string]cleRules{
		"exchange": {
			"contractId": cleAny, "keys": cleAny, "kind": cleIsName, "recordId": cleIsName,
			"attempts": cleEvery(cleAttempt.shaped), "commit": cleReply.optional, "orderId": cleIsName,
			"receipt": cleRules{"orderId": cleIsName, "ticket": cleIsName}.optional,
		},
		"delegated-read": {
			"contractId": cleAny, "keys": cleAny, "kind": cleIsName, "recordId": cleIsName,
			"participants": cleNames,
			"request":      cleRules{"object": cleIsName, "requestId": cleIsName, "verb": cleIs("get")}.shaped,
			"handoffs":     cleEvery(cleRules{"from": cleIsName, "requestDigest": cleIsHex, "to": cleIsName}.wire),
			"decision":     cleRules{"outcome": cleIs("allow"), "permitted": cleNames, "requestDigest": cleIsHex}.optional,
			"readRecord":   cleRules{"reader": cleIsName, "requestDigest": cleIsHex}.optional,
		},
	}
)

func cleWellFormed(record cleObject) bool {
	kind, _ := record["kind"].(string)
	rules, known := cleShapes[kind]
	if !known || !rules.shaped(record) {
		return false
	}
	signers := []any{"owner"}
	if kind == "exchange" {
		ids := []any{}
		for _, a := range record["attempts"].([]any) {
			ids = append(ids, a.(cleObject)["request"].(cleObject)["attemptId"])
		}
		if len(ids) == 0 || !cleNames(ids) {
			return false
		}
	} else {
		roster := record["participants"].([]any)
		signers = append([]any{"gateway", "backend"}, roster...)
		if len(roster) < 2 || !cleNames(signers) {
			return false
		}
	}
	keys := cleRules{}
	for _, signer := range signers {
		keys[signer.(string)] = cleOctets(ed25519.PublicKeySize)
	}
	return keys.shaped(record["keys"])
}

// cleCanonical is the RFC 8785 form of a value the shape rules admitted, so it holds only
// objects, arrays and strings of one ASCII alphabet, and encoding it cannot fail.
func cleCanonical(v any) []byte {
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

func cleDigest(v any) string { return sha(cleCanonical(v)) }

// cleOne is the fault of a claim that rests on one signed record with these members.
func cleOne(wire any, kind string, key any, expected cleObject) string {
	record, ok := wire.(cleObject)
	if !ok {
		return cleMissing
	}
	public, errKey := decodeCanonical(base64.StdEncoding, key.(string))
	sig, errSig := decodeCanonical(base64.StdEncoding, record["sig"].(string))
	message := append([]byte(cleSigningDomain+"#"+kind+"\x00"), cleCanonical(record["claims"])...)
	if errKey != nil || errSig != nil || !ed25519Verify(public, message, sig) {
		return cleInvalid
	}
	claims := record["claims"].(cleObject)
	for name, value := range expected {
		if !reflect.DeepEqual(claims[name], value) {
			return cleMismatch
		}
	}
	return ""
}

func cleExchange(r cleObject) []cleFault {
	key, attempts := r["keys"].(cleObject)["owner"], r["attempts"].([]any)
	names := cleObject{"orderId": r["orderId"]}
	receipt := cleOne(r["receipt"], "receipt", key, names)
	if receipt == "" {
		names["receiptDigest"] = cleDigest(r["receipt"])
	}
	original := cleOne(r["commit"], "commit", key, names)
	seen, named, unbacked := map[string]bool{}, any(nil), false
	for _, item := range attempts {
		attempt := item.(cleObject)
		stated, digestOnly := attempt["request"].(cleObject)["requestDigest"].(string)
		request := stated
		if !digestOnly {
			request = cleDigest(attempt["request"])
		}
		if !digestOnly && original == "" && r["commit"].(cleObject)["claims"].(cleObject)["requestDigest"] == request {
			named = attempt["request"].(cleObject)["op"]
		}
		if attempt["reply"] != nil {
			unbacked = unbacked || digestOnly
			expected := cleObject{"requestDigest": request}
			for name, value := range names {
				expected[name] = value
			}
			seen[cleOne(attempt["reply"], "reply", key, expected)] = true
		}
	}
	if original == "" && (receipt != "" || named == nil) {
		original = cleMissing
	} else if original == "" && named != "submit" {
		original = cleMismatch
	}
	signatures := ""
	if len(seen) == 0 {
		signatures = cleMissing
	} else if seen[cleInvalid] {
		signatures = cleInvalid
	}
	attribution := ""
	if seen[cleMismatch] {
		attribution = cleMismatch
	} else if signatures != "" || unbacked {
		attribution = cleMissing
	}
	return []cleFault{{"receipt", receipt}, {"reply_signatures", signatures},
		{"reply_attribution", attribution}, {"original_attribution", original}}
}

// cleHistory asks for a receipt of every neighbouring pair of the roster, signed by the one
// who received.
func cleHistory(r cleObject, request string) string {
	roster, keys := r["participants"].([]any), r["keys"].(cleObject)
	due, have := map[[2]any]bool{}, map[[2]any]bool{}
	for i := 1; i < len(roster); i++ {
		due[[2]any{roster[i-1], roster[i]}] = true
	}
	handoffs := r["handoffs"].([]any)
	for _, wire := range handoffs {
		claims := wire.(cleObject)["claims"].(cleObject)
		pair := [2]any{claims["from"], claims["to"]}
		if !due[pair] {
			return cleMismatch
		}
		have[pair] = true
	}
	seen := map[string]bool{}
	for _, wire := range handoffs {
		to := wire.(cleObject)["claims"].(cleObject)["to"].(string)
		seen[cleOne(wire, "handoff", keys[to], cleObject{"requestDigest": request})] = true
	}
	switch {
	case seen[cleInvalid]:
		return cleInvalid
	case seen[cleMismatch]:
		return cleMismatch
	case len(have) != len(due):
		return cleMissing
	}
	return ""
}

func cleDelegatedRead(r cleObject) []cleFault {
	keys, roster, request := r["keys"].(cleObject), r["participants"].([]any), cleDigest(r["request"])
	return []cleFault{
		{"handoff_history", cleHistory(r, request)},
		{"decision", cleOne(r["decision"], "decision", keys["gateway"],
			cleObject{"permitted": roster, "requestDigest": request})},
		{"read", cleOne(r["readRecord"], "read", keys["backend"],
			cleObject{"reader": roster[len(roster)-1], "requestDigest": request})},
	}
}

func cleJudge(record cleObject) cleAnswer {
	contract, present := record["contractId"]
	text, _ := contract.(string)
	reason := ""
	switch {
	case !present:
		reason = "contract_id_missing"
	case identifiers.CanonicalIdentifier(text) != cleContractID:
		reason = "contract_id_unknown"
	case !cleWellFormed(record):
		reason = "record_malformed"
	}
	if reason != "" {
		return cleAnswer{Claims: map[string]string{}, Decision: "refused", Reason: reason}
	}
	faults := cleDelegatedRead
	if record["kind"] == "exchange" {
		faults = cleExchange
	}
	answer := cleAnswer{Claims: map[string]string{}, Decision: "verified", Reason: "every_claim_established"}
	for _, f := range faults(record) {
		state, decision := "established", answer.Decision
		switch {
		case f.fault == cleMissing && f.claim == "read":
			state, decision = "unknown", "incomplete"
		case f.fault == cleMissing:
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
