package corpusreaders

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1" // #nosec G505 -- the git empty-tree object name under sha1 is a published constant, not a MAC
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/probityai/agent-evidence-vectors/aee"
	"github.com/probityai/agent-evidence-vectors/internal/identifiers"
)

func init() { register(auditRecord{}) }

// auditRecord judges corpora/vectors-agent-audit-record/, the conformance corpus of
// Appendix B of draft-gilda-audit-agent-audit-record-00, which replaces
// draft-gilda-wimse-agent-audit-record-02: every evaluation carries inputs,
// each entry's age runs from lastResult to the reference time, and the
// unavailable inputs are derived from the entries. The reference time is
// decision.reportedAt, and an age equal to maxAge is fresh (FR2), under the
// published text; under the text proposed for revision 05 it is
// decision.evaluatedAt when the record carries it (FR21 to FR27) and an age
// equal to maxAge is stale (FR24, FR28, PS1c). Every member is judged under the
// text it is labelled with (arManifest.textFor). Rows R1 to R9 are retained
// records, the envelope beside its retention entry, and each is judged twice:
// the envelope's verdict, and the dating check of Section 4.7.1, reported
// beside the verdict.
//
// It is the Go rail over that corpus, restated from the draft rather than
// imported from the Python reader at packaging/agent_evidence_vectors/
// auditrecord.py. The rules run in the order the draft's "Verifying a record"
// section gives: the signature over the RFC 8785 bytes, the JSON profile,
// membership, then the recomputes. The manifest pins one code per reject
// member and that code is the first refusal, so the order is part of the
// published answer and matches the Python reader's.
type auditRecord struct{}

func (auditRecord) Suite() string { return "agent-audit-record-conformance" }

const (
	arStatementType = "https://in-toto.io/Statement/v1"
	arPayloadType   = "application/vnd.in-toto+json"
	arMaxDepth      = 128
	arUnattributed  = "unattributed"
)

var arEmptyTree = map[string]string{
	"sha1":   arEmptyTreeDigest(true),
	"sha256": arEmptyTreeDigest(false),
}

func arEmptyTreeDigest(isSHA1 bool) string {
	if isSHA1 {
		sum := sha1.Sum([]byte("tree 0\x00")) // #nosec G401 -- a published object name, not a security use
		return hex.EncodeToString(sum[:])
	}
	return sha([]byte("tree 0\x00"))
}

var arVocabularies = []struct {
	path    string
	allowed []string
}{
	{"tier", []string{"voluntary", "authoritative"}},
	{"hashAlgorithm", []string{"sha256"}},
	{"agent.authentication", []string{"wimse-wpt", "http-message-signature", "mtls", "oauth-access-token", "api-key", "none"}},
	{"delegation.subjectKind", []string{"user", "system", "none"}},
	{"resource.kind", []string{"path", "uri", "tool"}},
	{"resource.binding", []string{"digest-bound", "not-bindable"}},
	{"decision.reported", []string{"permit", "deny", "permit-with-conditions"}},
	{"effect.observed", []string{"occurred", "none", "unknown"}},
	{"effect.interval.baseResolution", []string{"supplied", "empty-tree"}},
	{"agreement", []string{"agree", "disagree", "not-exercised", "indeterminate", "one-sided"}},
	{"correlation.scope", []string{"producer", "cross-party"}},
	{"correlation.timeBasis", []string{"beacon-anchored", "asserted"}},
	{"correlation.externalAnchor.kind", []string{"rfc3161", "transparency-log", "opentimestamps"}},
	{"posture.reported", []string{"no_network", "allowlist", "sinkhole", "unsafe_bypass_egress"}},
	{"posture.observed", []string{"no_network", "allowlist", "sinkhole", "unsafe_bypass_egress"}},
	{"posture.agreement", []string{"agree", "disagree"}},
	{"observation.vantage", []string{"below-observed", "peer", "self"}},
	{"evaluation.status", []string{"evaluated", "not-evaluated"}},
	{"oversight.act", []string{"observation", "check", "decision", "release"}},
}

// arEvaluationInputs is the closed set an evaluation entry names its input
// from: the standing source, the key source, the consumption state and the
// policy source (Table 3 of the successor draft).
var arEvaluationInputs = []string{"standing-source", "key-source", "consumption-state", "policy-source"}

// arUnavailableInputs is the set an evaluation that did not happen names its
// missing inputs from. It is the same table, under its own name so a test can
// narrow one without the other.
var arUnavailableInputs = []string{"standing-source", "key-source", "consumption-state", "policy-source"}

// arPredicateTypeV2 is the second URI revision 03 publishes (Section 8) for the
// input set extended by arV2Inputs. A closed set grows only under a new URI, so
// a verifier configured for the v1 URI never meets a value it must refuse there
// (rows PS1 and PS2).
var arPredicateTypeV2 = identifiers.Identifier("agent-evidence-vectors/predicate/v2/agent-audit-record")

// arV2Inputs is what the v2 URI adds to both input sets, and only under that
// URI: the source the principal's standing is established from.
var arV2Inputs = []string{"principal-standing-source"}

// arInputsUnder is base under the v1 URI and base with arV2Inputs under the v2
// URI, the one the verifier was configured to accept. It reads the sets at call
// time, so a test that narrows one narrows this too.
func arInputsUnder(predicateType string, base []string) []string {
	if identifiers.CanonicalIdentifier(predicateType) != arPredicateTypeV2 {
		return base
	}
	return append(append([]string{}, base...), arV2Inputs...)
}

// arEntryMembers are the three members an evaluation entry carries, each
// required, and no other.
var arEntryMembers = []string{"input", "lastResult", "maxAge"}

// arEntryOptional is the one member an entry may carry beside them, and only on
// a consumption-state entry (Section 5.4 of revision 01): the cumulative-limit
// state the decision point read.
var arEntryOptional = []string{"consumption"}

const arConsumptionInput = "consumption-state"

// arConsumptionMembers are the members of consumption, each required, and no
// other than arConsumptionOptional. arConsumptionCounts are the non-negative
// integers among them, in the smallest subunit of unit. arConsumptionOptional is
// the one member consumption may carry beside the required ones: the digest of
// the limit document this record's limitDigest replaced.
var (
	arConsumptionMembers = []string{"limitDigest", "unit", "limit", "consumed", "reserved",
		"requested", "held", "stateRevision"}
	arConsumptionCounts   = []string{"limit", "consumed", "reserved", "requested", "stateRevision"}
	arHeldMembers         = []string{"operationKey", "requestDigest", "amount"}
	arConsumptionOptional = []string{"supersedes", "asset", "payee", "settled"}
	// arHeldOptional are the members a held entry may carry beside them: the
	// payee digest of that permit's payment (CS41, CS42) and its deadline, an
	// instant, which a zero settlement keeps (CS50 to CS54).
	arHeldOptional = []string{"payee", "deadline"}
	// arSettledMembers are the members of settled, each required: the amount,
	// asset and payee a paid call settled on, where they were read, and the
	// transaction read (CS43 to CS47). arSettledSources is the one source: the
	// chain, never the signed payment, which shows only what was approved.
	arSettledMembers = []string{"amount", "asset", "payee", "source", "transaction"}
	arSettledSources = []string{"chain"}
	// arAssetMembers are the members of asset, the exact asset a consumption
	// counts in when no ISO 4217 code names it: a CAIP-19 asset id and the
	// decimals of its smallest subunit. A record carries unit or asset, never both
	// (CS34 to CS40).
	arAssetMembers = []string{"id", "decimals"}
)

// arAssetDecimalsMax is the largest decimals an asset may declare (an ERC-20
// decimals is a uint8).
const arAssetDecimalsMax = 255

// arCAIP19 is a CAIP-19 asset id: chain_id "/" asset_namespace ":"
// asset_reference, with an optional token id.
var arCAIP19 = regexp.MustCompile(`^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}/[-a-z0-9]{3,8}:[-.%a-zA-Z0-9]{1,128}(/[-.%a-zA-Z0-9]{1,78})?$`)

// arConsumptionChecks names the sentences of the consumption rule so a test can
// weaken one at a time: where the member sits, that reserved is the held sum,
// that held keys are distinct, that the call carries its operation key, that
// counts are non-negative integers, that stateRevision is required, that one
// key is one request, that supersedes is a digest, and that it names another
// limit document than the record's own.
var arConsumptionChecks = map[string]bool{
	"misplaced": true, "reserved": true, "distinct-keys": true, "operation-key": true,
	"counts": true, "state-revision": true, "key-reuse": true, "retry-amount": true,
	"supersedes-digest": true, "supersedes-self": true,
	"asset-id": true, "asset-decimals": true, "asset-exclusive": true,
	"retry-payee": true, "settled-amount": true, "settled-terms": true, "settled-source": true,
	"zero-settled-transaction": true, "empty-transaction-nonzero": true, "transaction-at-zero": true, "zero-settled-deadline": true,
}

// arTextPublished is the latest revision the IETF has published, the text a
// member carrying draftRevision is judged under. arTextProposed05 adds the rules
// docs/proposals/ propose for revision 05: decision.evaluatedAt as the reference
// time, the at-or-past freshness boundary, the principal members
// identityProvider and pinnedThumbprint, and a hold released only by a record
// dated after its deadline. The names are agent-evidence-verify's (0.11.0).
const (
	arTextPublished  = "draft-gilda-audit-agent-audit-record-04"
	arTextProposed05 = "draft-gilda-audit-agent-audit-record-05-proposed"
)

// arStaleAtMaxAge says, by text, whether an input whose age equals its maxAge
// is stale: fresh under the published text (-04 Section 5.4, FR2), stale under
// the proposed text (FR24, FR28, PS1c). A test sets one entry to ask what a
// reader with the other boundary does.
var arStaleAtMaxAge = map[string]bool{arTextPublished: false, arTextProposed05: true}

// arDeadlineInclusive says, by text, whether a record dated exactly at a zero
// settlement's deadline ends its hold: at or after it under the published text
// (CS54), only after it under the proposed text (CS55). A
// test sets it false.
var arDeadlineInclusive = map[string]bool{arTextPublished: true, arTextProposed05: false}

// arUnreadableRecordEntry says, by text, what the dating check reports of the
// entry beside a record that cannot be read. Revision 04's Appendix B prints the
// entry malformed (row X15), and no section of it states a rule that makes it so;
// the text proposed for revision 05 says the check is not evaluated.
var arUnreadableRecordEntry = map[string]string{arTextPublished: "malformed", arTextProposed05: "not-evaluated"}

// arSettledReadingHeld reads the held amount, not the settled one, as what a
// later record of the ledger counts for a call that carries settled. A test
// sets it; the draft reads the settled amount (CS48).
var arSettledReadingHeld = false

// arRetryOf says whether a held entry is the one this call retries. Retry
// identity is the agent's operation key and nothing else: a request digest is
// a content digest, so two intended payments with the same action, arguments
// and resource share one (CS11, CS12). It is a variable so a test can ask what
// a reader keyed on the request digest would do.
var arRetryOf = func(held, decision map[string]any) bool {
	key, carried := decision["operationKey"].(string)
	return carried && held["operationKey"] == key
}

const (
	// arNeverHeld is the lastResult of an input the decision point never held.
	arNeverHeld = "none"
	// arSkewTolerance bounds every comparison between times two parties wrote.
	arSkewTolerance = 300 * time.Second
)

// arEvaluationMembers are the only members an evaluation object may carry (EV12).
var arEvaluationMembers = []string{"status", "inputs", "unavailableInput"}

// arOversightMembers are the only members an oversight object may carry.
var arOversightMembers = []string{"act", "recordDigest"}

var arRemediationVocab = map[string][]string{
	"cause": {"session-revoked", "risk-elevated", "subject-disabled", "token-replay-suspected",
		"policy-changed", "operator-action"},
	"enforcement": {"access-attenuated", "session-terminated", "tokens-discarded",
		"privileges-reduced", "reevaluated", "not-enforced"},
	"postEnforcementEffect": {"occurred", "none", "unknown"},
}

var arTopMembers = []string{
	"recordId", "tier", "hashAlgorithm", "agent", "delegation", "resource", "decision",
	"effect", "agreement", "correlation", "posture", "remediation", "observation",
	"fieldEvidence", "doesNotAssert", "issuedAt", "evaluation",
}

var arNestedMembers = []struct {
	path  string
	names []string
}{
	{"agent", []string{"id", "credentialDigest", "authentication", "signers"}},
	{"delegation", []string{"subject", "subjectKind", "authorityDigest"}},
	{"resource", []string{"kind", "id", "binding"}},
	{"decision", []string{"action", "requestDigest", "reported", "decisionPointId", "policyDigest", "reportedAt"}},
	{"effect", []string{"observed", "interval", "pathScope", "writes"}},
	{"effect.interval", []string{"beforeRoot", "afterRoot", "baseResolution", "openedAt", "sealedAt"}},
	{"correlation", []string{"id", "scope", "timeBasis"}},
	{"posture", []string{"reported", "reportedDigest", "observed", "observedDigest", "assessedAt", "agreement"}},
	{"observation", []string{"vantage", "coverage"}},
	{"observation.coverage", []string{"scopeComplete", "gaps"}},
	{"evaluation", []string{"status", "inputs"}},
}

var (
	arWriteMembers       = []string{"path", "preStateDigest", "postStateDigest", "requestDigest", "inScope"}
	arRemediationMembers = []string{"cause", "signalReceivedAt", "enforcedAt", "enforcement",
		"postEnforcementEffect", "postEnforcementRoot"}
	arCommitmentMembers = []string{"committedAt", "witnessNonce", "commitmentDigest", "keyid", "sig"}
	arFieldEvidenceKeys = []string{"agent", "correlation", "decision", "delegation", "posture",
		"remediation", "resource"}
)

// errMalformed carries the first refusal code.
type errMalformed struct{ code string }

func (e errMalformed) Error() string { return e.code }

func arRefuse(code string) error { return errMalformed{code} }

type arState struct {
	statement     map[string]any
	pred          map[string]any
	tier          string
	predicateType string
	text          string
}

// arAt walks a dotted path through nested objects. A missing or mistyped step
// returns ok=false, which the rules read as a shape defect.
func arAt(root map[string]any, dotted string) (any, bool) {
	var node any = root
	for _, part := range strings.Split(dotted, ".") {
		object, ok := node.(map[string]any)
		if !ok {
			return nil, false
		}
		node, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return node, true
}

func arObj(root map[string]any, dotted string) map[string]any {
	value, _ := arAt(root, dotted)
	object, _ := value.(map[string]any)
	return object
}

func arStr(root map[string]any, dotted string) string {
	value, _ := arAt(root, dotted)
	s, _ := value.(string)
	return s
}

func arList(root map[string]any, dotted string) []any {
	value, _ := arAt(root, dotted)
	list, _ := value.([]any)
	return list
}

func arContains(values []string, v string) bool {
	for _, candidate := range values {
		if candidate == v {
			return true
		}
	}
	return false
}

func arDigest(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := aee.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	return sha(canonical), nil
}

func arUnder(path, scope string) bool {
	if scope == "/" {
		return strings.HasPrefix(path, "/")
	}
	base := scope
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return path == strings.TrimSuffix(scope, "/") || strings.HasPrefix(path, base)
}

// arRFC3339 is an RFC 3339 date-time (Section 5.6): the separator and the Z in
// either case, seconds required, a fraction of any length, a numeric offset with
// its colon. time.Parse alone also reads a comma fraction, which RFC 3339 does
// not allow, and refuses the lowercase t and z, which it does.
var arRFC3339 = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$`)

// arOffsetInRange holds a numeric offset to RFC 3339's bounds, hours at most 23 and
// minutes at most 59, which time.Parse does not (it reads +24:00 and +05:60).
func arOffsetInRange(zone string) bool {
	if len(zone) != 6 {
		return true // Z or z
	}
	return zone[1:3] <= "23" && zone[4:6] <= "59"
}

// arInstant reads an RFC 3339 date-time, its fraction kept to the microsecond as
// the Python reader keeps it, so the two rails order every pair of times alike. A
// seconds value of 60 is a leap second, read only at 23:59 UTC on the last day of a
// month (Sections 5.6 and 5.7), as the instant one second after 23:59:59.
func arInstant(value string) (time.Time, error) {
	m := arRFC3339.FindStringSubmatch(value)
	if m == nil || !arOffsetInRange(m[8]) {
		return time.Time{}, arRefuse("timestamp-malformed")
	}
	second, fraction := m[6], m[7]
	if second == "60" {
		second = "59"
	}
	if len(fraction) > 6 {
		fraction = fraction[:6]
	}
	if fraction != "" {
		fraction = "." + fraction
	}
	text := m[1] + "-" + m[2] + "-" + m[3] + "T" + m[4] + ":" + m[5] + ":" + second + fraction + strings.ToUpper(m[8])
	instant, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, arRefuse("timestamp-malformed")
	}
	if m[6] != "60" {
		return instant, nil
	}
	utc := instant.UTC()
	if utc.Hour() != 23 || utc.Minute() != 59 || utc.AddDate(0, 0, 1).Day() != 1 {
		return time.Time{}, arRefuse("timestamp-malformed")
	}
	return instant.Add(time.Second), nil
}

func arDepth(value any) int {
	best := 0
	switch t := value.(type) {
	case map[string]any:
		for _, child := range t {
			if d := arDepth(child); d > best {
				best = d
			}
		}
		return 1 + best
	case []any:
		for _, child := range t {
			if d := arDepth(child); d > best {
				best = d
			}
		}
		return 1 + best
	}
	return 0
}

// arWrittenAsFloat reports whether any number in the value is written with a
// fraction or an exponent, whatever its value: the profile refuses the token,
// so 1.0 and 1e2 are refused although each denotes an integer.
func arWrittenAsFloat(v any) bool {
	switch t := v.(type) {
	case json.Number:
		return strings.ContainsAny(string(t), ".eE")
	case map[string]any:
		for _, e := range t {
			if arWrittenAsFloat(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if arWrittenAsFloat(e) {
				return true
			}
		}
	}
	return false
}

// arParse applies the JSON profile and returns the RFC 8785 bytes and the
// decoded statement. A repeated name or an unsafe integer is refused by the
// canonicalizer; the depth bound is counted here with the top-level value as
// level one, so a Statement nested 129 levels deep is refused.
func arParse(payload []byte) ([]byte, map[string]any, error) {
	if err := aee.CheckIJSON(payload); err != nil {
		switch {
		case errors.Is(err, aee.ErrDuplicateMember):
			return nil, nil, arRefuse("duplicate-member")
		case errors.Is(err, aee.ErrUnsafeInteger):
			return nil, nil, arRefuse("unsafe-integer")
		case errors.Is(err, aee.ErrNonIntegerNumber):
			return nil, nil, arRefuse("value-not-representable")
		case errors.Is(err, aee.ErrInputTooDeep):
			return nil, nil, arRefuse("nesting-too-deep")
		}
		return nil, nil, arRefuse("not-parseable")
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, nil, arRefuse("not-parseable")
	}
	if arDepth(value) > arMaxDepth {
		return nil, nil, arRefuse("nesting-too-deep")
	}
	if arWrittenAsFloat(value) {
		return nil, nil, arRefuse("value-not-representable")
	}
	canonical, err := aee.Canonicalize(payload)
	if err != nil {
		if errors.Is(err, aee.ErrInputTooDeep) {
			return nil, nil, arRefuse("nesting-too-deep")
		}
		return nil, nil, arRefuse("not-parseable")
	}
	statement, ok := value.(map[string]any)
	if !ok {
		return nil, nil, arRefuse("statement-shape")
	}
	return canonical, statement, nil
}

type arReport struct {
	verdict string
	code    string
	tier    string
}

// arVerify judges one DSSE envelope. disabled names one rule to skip, which is
// how the mutation test asks whether that rule is load-bearing.
func arVerify(raw []byte, predicateType, observerKey, text, disabled string) arReport {
	var envelope struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	if err := aee.CheckIJSON(raw); err != nil || strictUnmarshal(raw, &envelope) != nil ||
		envelope.PayloadType != arPayloadType {
		return arReport{verdict: "malformed", code: "envelope-unreadable"}
	}
	payload, err := decodeCanonical(base64.StdEncoding, envelope.Payload)
	if err != nil {
		return arReport{verdict: "malformed", code: "envelope-unreadable"}
	}
	canonical, statement, err := arParse(payload)
	if err != nil {
		return arReport{verdict: "malformed", code: err.Error()}
	}
	if disabled != "signature" && !arSignatureHolds(envelope.Signatures, canonical, observerKey) {
		return arReport{verdict: "malformed", code: "signature-invalid"}
	}
	pred, ok := statement["predicate"].(map[string]any)
	if _, isList := statement["subject"].([]any); !ok || !isList {
		return arReport{verdict: "malformed", code: "statement-shape"}
	}
	state := &arState{statement: statement, pred: pred, predicateType: predicateType, text: text}
	for _, rule := range arRules(predicateType) {
		if rule.name == disabled {
			continue
		}
		if err := arRun(rule.check, state); err != nil {
			return arReport{verdict: "malformed", code: err.Error(), tier: state.tier}
		}
	}
	return arReport{verdict: "valid", tier: state.tier}
}

// arRun converts a panic from a mistyped member into a refusal, so one member
// with a shape no rule names cannot stop the replay of the rest.
func arRun(check func(*arState) error, state *arState) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = arRefuse("unhandled-shape")
		}
	}()
	return check(state)
}

func arSignatureHolds(signatures []struct {
	Sig string `json:"sig"`
}, canonical []byte, observerKey string) bool {
	key, err := hex.DecodeString(observerKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	message := aee.PAE(arPayloadType, canonical)
	for _, entry := range signatures {
		sig, err := decodeCanonical(base64.StdEncoding, entry.Sig)
		if err == nil && ed25519.Verify(ed25519.PublicKey(key), message, sig) {
			return true
		}
	}
	return false
}

type arRule struct {
	name  string
	check func(*arState) error
}

func arRules(predicateType string) []arRule {
	return []arRule{
		{"statement", func(s *arState) error {
			if s.statement["_type"] != arStatementType {
				return arRefuse("statement-type-unexpected")
			}
			if identifiers.CanonicalValue(s.statement["predicateType"]) != identifiers.CanonicalIdentifier(predicateType) {
				return arRefuse("predicate-type-mismatch")
			}
			return nil
		}},
		{"subject-interval", arRuleSubjectInterval},
		{"required-members", arRuleRequiredMembers},
		{"closed-vocabularies", arRuleVocabularies},
		{"evaluation", arRuleEvaluation},
		{"oversight", arRuleOversight},
		{"sequence", arRuleSequence},
		{"consumption", arRuleConsumption},
		{"delegation", func(s *arState) error {
			if arStr(s.pred, "delegation.subjectKind") == "none" && arStr(s.pred, "delegation.subject") != "none" {
				return arRefuse("delegation-subject-inconsistent")
			}
			return nil
		}},
		{"principal", arRulePrincipal},
		{"data-subject", arRuleDataSubject},
		{"binding", arRuleBinding},
		{"request-digest", arRuleRequestDigest},
		{"subject-after-root", func(s *arState) error {
			subject := s.statement["subject"].([]any)
			digest := arStr(subject[1].(map[string]any), "digest.sha256")
			if digest != arStr(s.pred, "effect.interval.afterRoot") {
				return arRefuse("subject-after-root-mismatch")
			}
			return nil
		}},
		{"external-anchor", func(s *arState) error {
			correlation := arObj(s.pred, "correlation")
			_, anchor := correlation["externalAnchor"]
			if (correlation["timeBasis"] == "beacon-anchored") != anchor {
				return arRefuse("external-anchor-inconsistent")
			}
			return nil
		}},
		{"remediation-order", arRuleRemediationOrder},
		{"issued-after-sealed", arRuleIssuedAfterSealed},
		{"empty-tree", func(s *arState) error {
			if arStr(s.pred, "effect.interval.baseResolution") != "empty-tree" {
				return nil
			}
			if arStr(s.pred, "effect.interval.beforeRoot") != arEmptyTree[arStr(s.pred, "hashAlgorithm")] {
				return arRefuse("empty-tree-constant-mismatch")
			}
			return nil
		}},
		{"commitment", arRuleCommitment},
		{"write-chain", arRuleWriteChain},
		{"path-scope-literal", func(s *arState) error {
			for _, scope := range arList(s.pred, "effect.pathScope") {
				text, ok := scope.(string)
				if !ok || strings.ContainsAny(text, "*?[]{}") {
					return arRefuse("path-scope-glob")
				}
			}
			return nil
		}},
		{"coverage", arRuleCoverage},
		{"tier", arRuleTier},
		{"write-scope", arRuleWriteScope},
		{"observed", func(s *arState) error {
			if arStr(s.pred, "effect.observed") != arDeriveObserved(s.pred) {
				return arRefuse("effect-observed-underivable")
			}
			return nil
		}},
		{"agreement", arRuleAgreement},
		{"posture-agreement", func(s *arState) error {
			p := arObj(s.pred, "posture")
			equal := p["reported"] == p["observed"] && p["reportedDigest"] == p["observedDigest"]
			want := "disagree"
			if equal {
				want = "agree"
			}
			if p["agreement"] != want {
				return arRefuse("posture-agreement-underivable")
			}
			return nil
		}},
		{"field-evidence", arRuleFieldEvidence},
	}
}

func arRuleSubjectInterval(s *arState) error {
	_, hasInterval := arAt(s.pred, "effect.interval")
	want := 1
	if hasInterval {
		want = 2
	}
	if len(s.statement["subject"].([]any)) != want {
		return arRefuse("subject-interval-mismatch")
	}
	return nil
}

func arHasAll(object map[string]any, names []string) bool {
	if object == nil {
		return false
	}
	for _, name := range names {
		if _, ok := object[name]; !ok {
			return false
		}
	}
	return true
}

func arRuleRequiredMembers(s *arState) error {
	if !arHasAll(s.pred, arTopMembers) {
		return arRefuse("member-missing")
	}
	for _, nested := range arNestedMembers {
		if !arHasAll(arObj(s.pred, nested.path), nested.names) {
			return arRefuse("member-missing")
		}
	}
	for _, write := range arList(s.pred, "effect.writes") {
		object, _ := write.(map[string]any)
		if !arHasAll(object, arWriteMembers) {
			return arRefuse("member-missing")
		}
	}
	for _, row := range arList(s.pred, "remediation") {
		object, _ := row.(map[string]any)
		if !arHasAll(object, arRemediationMembers) {
			return arRefuse("member-missing")
		}
	}
	return nil
}

func arRuleVocabularies(s *arState) error {
	for _, vocab := range arVocabularies {
		value, present := arAt(s.pred, vocab.path)
		if !present {
			continue // only correlation.externalAnchor.kind is conditional; its rule runs later
		}
		text, _ := value.(string)
		if !arContains(vocab.allowed, text) {
			return arRefuse("value-outside-vocabulary")
		}
	}
	for _, row := range arList(s.pred, "remediation") {
		object := row.(map[string]any)
		for _, name := range sortedKeys(arRemediationVocab) {
			text, _ := object[name].(string)
			if !arContains(arRemediationVocab[name], text) {
				return arRefuse("value-outside-vocabulary")
			}
		}
	}
	for _, value := range arObj(s.pred, "fieldEvidence") {
		if value != "substrate-covered" && value != "producer-asserted" {
			return arRefuse("value-outside-vocabulary")
		}
	}
	return nil
}

// arMaxAge reads an entry's maxAge: a non-negative integer, never a string,
// a fraction or a negative number.
func arMaxAge(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil || parsed < 0 {
		return 0, false
	}
	return parsed, true
}

// arEntryUnavailable says whether one entry is stale or never established at
// the reference time: its age passes maxAge, or equals it under a text that
// puts the boundary there (arStaleAtMaxAge). A lastResult later than the
// reference time by more than the skew tolerance is malformed (FR9, FR27).
func arEntryUnavailable(entry map[string]any, maxAge int64, reference time.Time, text string) (bool, error) {
	last, _ := entry["lastResult"].(string)
	if last == arNeverHeld {
		return true, nil
	}
	produced, err := arInstant(last)
	if err != nil {
		return false, err
	}
	if produced.Sub(reference) > arSkewTolerance {
		return false, arRefuse("evaluation-result-after-decision")
	}
	if maxAge > math.MaxInt64/int64(time.Second) {
		return false, nil // no age a Duration can hold reaches it
	}
	age, bound := reference.Sub(produced), time.Duration(maxAge)*time.Second
	if arStaleAtMaxAge[text] {
		return age >= bound, nil
	}
	return age > bound, nil
}

// arReferenceTime is the time every evaluation entry's age is measured to:
// decision.reportedAt under the published text; under the proposed text,
// decision.evaluatedAt when the record carries it. A decision is not reported
// before it is evaluated, and both times are the decision point's, so the skew
// tolerance does not apply between them: an evaluatedAt later than reportedAt is
// malformed (FR25, FR26, FR30), and one equal to it is not (FR29).
func arReferenceTime(pred map[string]any, text string) (time.Time, error) {
	reportedAt, err := arInstant(arStr(pred, "decision.reportedAt"))
	if err != nil {
		return time.Time{}, err
	}
	raw, carried := arAt(pred, "decision.evaluatedAt")
	if !carried || text != arTextProposed05 {
		return reportedAt, nil
	}
	written, isString := raw.(string)
	if !isString {
		return time.Time{}, arRefuse("timestamp-malformed")
	}
	evaluatedAt, err := arInstant(written)
	if err != nil {
		return time.Time{}, err
	}
	if evaluatedAt.After(reportedAt) {
		return time.Time{}, arRefuse("evaluation-result-after-decision")
	}
	return evaluatedAt, nil
}

// arDeriveUnavailable holds every evaluation entry to its shape and returns
// the inputs that are stale or were never established, in entry order. An
// entry's input is held to allowed.
func arDeriveUnavailable(pred map[string]any, allowed []string, text string) ([]string, error) {
	entries, ok := arAt(pred, "evaluation.inputs")
	list, isList := entries.([]any)
	if !ok || !isList {
		return nil, arRefuse("evaluation-entry-malformed")
	}
	reference, err := arReferenceTime(pred, text)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var unavailable []string
	for _, item := range list {
		entry, isObject := item.(map[string]any)
		if !isObject {
			return nil, arRefuse("evaluation-entry-malformed")
		}
		if !arHasAll(entry, arEntryMembers) {
			return nil, arRefuse("member-missing")
		}
		for member := range entry {
			if !arContains(arEntryMembers, member) && !arContains(arEntryOptional, member) {
				return nil, arRefuse("evaluation-entry-malformed")
			}
		}
		name, _ := entry["input"].(string)
		if !arContains(allowed, name) {
			return nil, arRefuse("value-outside-vocabulary")
		}
		maxAge, valid := arMaxAge(entry["maxAge"])
		if !valid {
			return nil, arRefuse("evaluation-entry-malformed")
		}
		if seen[name] {
			return nil, arRefuse("evaluation-input-repeated")
		}
		seen[name] = true
		stale, err := arEntryUnavailable(entry, maxAge, reference, text)
		if err != nil {
			return nil, err
		}
		if stale {
			unavailable = append(unavailable, name)
		}
	}
	return unavailable, nil
}

// arRuleEvaluation derives the unavailable inputs from the entries. An
// evaluated decision derives none and names none; a decision that could not
// be evaluated names the derived set, each input once and no other. The
// reported decision and the agreement table are not read here: a verifier
// that could not evaluate still reports what it enforced, and this member
// says why.
func arRuleEvaluation(s *arState) error {
	for name := range arObj(s.pred, "evaluation") {
		if !arContains(arEvaluationMembers, name) {
			return arRefuse("evaluation-malformed")
		}
	}
	derived, err := arDeriveUnavailable(s.pred, arInputsUnder(s.predicateType, arEvaluationInputs), s.text)
	if err != nil {
		return err
	}
	evaluation := arObj(s.pred, "evaluation")
	raw, carried := evaluation["unavailableInput"]
	if evaluation["status"] == "evaluated" {
		if carried || len(derived) > 0 {
			return arRefuse("evaluation-inconsistent")
		}
		return nil
	}
	inputs, ok := raw.([]any)
	if !carried || !ok || len(inputs) == 0 {
		return arRefuse("evaluation-inconsistent")
	}
	seen := map[string]bool{}
	allowed := arInputsUnder(s.predicateType, arUnavailableInputs)
	for _, item := range inputs {
		text, _ := item.(string)
		if !arContains(allowed, text) {
			return arRefuse("value-outside-vocabulary")
		}
		if seen[text] {
			return arRefuse("evaluation-inconsistent")
		}
		seen[text] = true
	}
	if len(seen) != len(derived) {
		return arRefuse("evaluation-inconsistent")
	}
	for _, name := range derived {
		if !seen[name] {
			return arRefuse("evaluation-inconsistent")
		}
	}
	return nil
}

// arRuleOversight checks the optional oversight member when it is present: an
// act from the closed set, which the vocabulary rule already held, and at most
// a digest of the overseer's own signed record beside it.
func arRuleOversight(s *arState) error {
	raw, present := s.pred["oversight"]
	if !present {
		return nil
	}
	oversight, ok := raw.(map[string]any)
	if !ok {
		return arRefuse("oversight-malformed")
	}
	if _, has := oversight["act"]; !has {
		return arRefuse("member-missing")
	}
	for name, value := range oversight {
		if !arContains(arOversightMembers, name) {
			return arRefuse("oversight-malformed")
		}
		if name == "recordDigest" {
			text, _ := value.(string)
			if !arIsDigest(text) {
				return arRefuse("oversight-malformed")
			}
		}
	}
	return nil
}

func arIsDigest(text string) bool {
	if len(text) != 64 {
		return false
	}
	for _, r := range text {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

func arRuleBinding(s *arState) error {
	resource := arObj(s.pred, "resource")
	_, carried := resource["argumentsDigest"]
	if resource["binding"] == "digest-bound" && !carried {
		return arRefuse("arguments-digest-missing")
	}
	if resource["binding"] == "not-bindable" && carried {
		return arRefuse("arguments-digest-forbidden")
	}
	return nil
}

// arRequestDigest is the RFC 8785 digest over action, argumentsDigest,
// resourceId and resourceKind; under not-bindable the object holds no
// argumentsDigest member at all.
func arRequestDigest(pred map[string]any) (string, error) {
	resource := arObj(pred, "resource")
	body := map[string]any{
		"action":       arStr(pred, "decision.action"),
		"resourceId":   resource["id"],
		"resourceKind": resource["kind"],
	}
	if resource["binding"] == "digest-bound" {
		body["argumentsDigest"] = resource["argumentsDigest"]
	}
	return arDigest(body)
}

func arRuleRequestDigest(s *arState) error {
	recomputed, err := arRequestDigest(s.pred)
	if err != nil || arStr(s.pred, "decision.requestDigest") != recomputed {
		return arRefuse("request-digest-mismatch")
	}
	first, _ := s.statement["subject"].([]any)[0].(map[string]any)
	if arStr(first, "digest.sha256") != recomputed {
		return arRefuse("subject-request-mismatch")
	}
	return nil
}

func arRuleRemediationOrder(s *arState) error {
	for _, row := range arList(s.pred, "remediation") {
		object := row.(map[string]any)
		enforced, err := arInstant(fmt.Sprint(object["enforcedAt"]))
		if err != nil {
			return err
		}
		signal, err := arInstant(fmt.Sprint(object["signalReceivedAt"]))
		if err != nil {
			return err
		}
		if enforced.Before(signal) {
			return arRefuse("remediation-order")
		}
	}
	return nil
}

// arRuleIssuedAfterSealed: issuedAt parses as an instant and is not earlier
// than effect.interval.sealedAt (IS1, IS2).
func arRuleIssuedAfterSealed(s *arState) error {
	issued, err := arInstant(fmt.Sprint(s.pred["issuedAt"]))
	if err != nil {
		return err
	}
	sealed, err := arInstant(arStr(s.pred, "effect.interval.sealedAt"))
	if err != nil {
		return err
	}
	if issued.Before(sealed) {
		return arRefuse("issued-before-sealed")
	}
	return nil
}

func arCommitment(pred map[string]any) (map[string]any, bool) {
	commitment := arObj(pred, "observation.priorCommitment")
	return commitment, arHasAll(commitment, arCommitmentMembers)
}

func arRuleCommitment(s *arState) error {
	commitment, complete := arCommitment(s.pred)
	if !complete {
		return nil
	}
	committed, err := arInstant(fmt.Sprint(commitment["committedAt"]))
	if err != nil {
		return err
	}
	opened, err := arInstant(arStr(s.pred, "effect.interval.openedAt"))
	if err != nil {
		return err
	}
	if !committed.Before(opened) {
		return arRefuse("commitment-order")
	}
	digest, err := arDigest(map[string]any{
		"authorityDigest": arStr(s.pred, "delegation.authorityDigest"),
		"beforeRoot":      arStr(s.pred, "effect.interval.beforeRoot"),
		"recordId":        s.pred["recordId"],
		"witnessNonce":    commitment["witnessNonce"],
	})
	if err != nil || commitment["commitmentDigest"] != digest {
		return arRefuse("commitment-digest-mismatch")
	}
	for _, signer := range arList(s.pred, "agent.signers") {
		if signer == commitment["keyid"] {
			return arRefuse("commitment-key-is-agent-signer")
		}
	}
	return nil
}

func arRuleWriteChain(s *arState) error {
	current := arStr(s.pred, "effect.interval.beforeRoot")
	for _, write := range arList(s.pred, "effect.writes") {
		object := write.(map[string]any)
		if object["preStateDigest"] != current {
			return arRefuse("write-chain-broken")
		}
		current, _ = object["postStateDigest"].(string)
	}
	if current != arStr(s.pred, "effect.interval.afterRoot") {
		return arRefuse("write-chain-broken")
	}
	return nil
}

func arScope(pred map[string]any) []string {
	var scope []string
	for _, entry := range arList(pred, "effect.pathScope") {
		text, _ := entry.(string)
		scope = append(scope, text)
	}
	return scope
}

func arInAnyScope(path string, scope []string) bool {
	for _, s := range scope {
		if arUnder(path, s) {
			return true
		}
	}
	return false
}

// arTierFailures lists the tier clauses a record fails, in the draft's order.
func arTierFailures(pred map[string]any) []string {
	var failed []string
	if arStr(pred, "observation.vantage") != "below-observed" {
		failed = append(failed, "tier-overclaim-vantage")
	}
	if _, complete := arCommitment(pred); !complete {
		failed = append(failed, "tier-overclaim-commitment")
	}
	scope := arScope(pred)
	if len(scope) == 0 {
		failed = append(failed, "tier-overclaim-scope")
	}
	// Revision 01: the coverage clause holds exactly when scopeComplete is
	// true (TI4, TI6). Revision 00's clause also held when every gap lay
	// outside pathScope, which passed TI6.
	if complete, _ := arAt(pred, "observation.coverage.scopeComplete"); complete != true {
		failed = append(failed, "tier-overclaim-coverage")
	}
	if arStr(pred, "resource.binding") != "digest-bound" {
		failed = append(failed, "tier-overclaim-binding")
	}
	return failed
}

// arGapInsideScope reports a coverage gap under a member of pathScope, as
// inScope is derived for a write (Section 5.7).
func arGapInsideScope(pred map[string]any) bool {
	scope := arScope(pred)
	for _, gap := range arList(pred, "observation.coverage.gaps") {
		text, _ := gap.(string)
		if arInAnyScope(text, scope) {
			return true
		}
	}
	return false
}

// arRuleCoverage refuses a gap inside pathScope beside scopeComplete of true,
// whatever tier the record declares (V4, V5; revision 01, Section 5.7).
func arRuleCoverage(s *arState) error {
	complete, _ := arAt(s.pred, "observation.coverage.scopeComplete")
	if complete == true && arGapInsideScope(s.pred) {
		return arRefuse("coverage-inconsistent")
	}
	return nil
}

func arRuleTier(s *arState) error {
	failed := arTierFailures(s.pred)
	s.tier = "authoritative"
	if len(failed) > 0 {
		s.tier = "voluntary"
	}
	if s.pred["tier"] == "authoritative" && len(failed) > 0 {
		return arRefuse(failed[0])
	}
	return nil
}

func arRuleWriteScope(s *arState) error {
	scope := arScope(s.pred)
	for _, write := range arList(s.pred, "effect.writes") {
		object := write.(map[string]any)
		path, _ := object["path"].(string)
		if object["inScope"] != arInAnyScope(path, scope) {
			return arRefuse("write-scope-mismatch")
		}
	}
	return nil
}

// arDeriveObserved: occurred for a write attributed to this request; none for
// no such write and no unattributed write inside pathScope; unknown otherwise.
func arDeriveObserved(pred map[string]any) string {
	own := arStr(pred, "decision.requestDigest")
	scope := arScope(pred)
	unknown := false
	for _, write := range arList(pred, "effect.writes") {
		object := write.(map[string]any)
		if object["requestDigest"] == own {
			return "occurred"
		}
		path, _ := object["path"].(string)
		if object["requestDigest"] == arUnattributed && arInAnyScope(path, scope) {
			unknown = true
		}
	}
	if unknown {
		return "unknown"
	}
	return "none"
}

func arDeriveAgreement(reported, observed string) string {
	switch {
	case observed == "unknown":
		return "indeterminate"
	case reported == "deny" && observed == "none":
		return "agree"
	case reported == "deny":
		return "disagree"
	case observed == "occurred":
		return "agree"
	}
	return "not-exercised"
}

func arRuleAgreement(s *arState) error {
	agreement := arStr(s.pred, "agreement")
	if agreement == "one-sided" {
		return arRefuse("agreement-reserved-value")
	}
	if agreement != arDeriveAgreement(arStr(s.pred, "decision.reported"), arStr(s.pred, "effect.observed")) {
		return arRefuse("agreement-underivable")
	}
	return nil
}

func arRuleFieldEvidence(s *arState) error {
	evidence := arObj(s.pred, "fieldEvidence")
	keys := sortedKeys(evidence)
	if strings.Join(keys, ",") != strings.Join(arFieldEvidenceKeys, ",") {
		return arRefuse("field-evidence-keys")
	}
	if arStr(s.pred, "observation.vantage") == "self" {
		for _, value := range evidence {
			if value == "substrate-covered" {
				return arRefuse("field-evidence-self-substrate")
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// The corpus judge.
// ---------------------------------------------------------------------------

type arManifest struct {
	AnchorTrust struct {
		TreeHeads    []arTreeHeadJSON    `json:"treeHeads"`
		BlockHeaders []arBlockHeaderJSON `json:"blockHeaders"`
	} `json:"anchorTrust"`
	PredicateType string            `json:"predicateType"`
	Counts        map[string]int    `json:"counts"`
	EmptyTree     map[string]string `json:"emptyTree"`
	CorpusDigest  string            `json:"corpusDigest"`
	Keys          struct {
		Observer struct {
			PublicKey string `json:"publicKey"`
		} `json:"observer"`
	} `json:"keys"`
	Vectors []arVector `json:"vectors"`
}

// typeFor is the URI a member is judged under: its own predicateType where it
// carries one (PS1 is judged by a verifier configured for the v2 URI), else the
// manifest's.
// textFor is the text a member is judged under: the proposed text for a member
// carrying proposed, the published text for every other member.
func (m *arManifest) textFor(v arVector) string {
	if v.proposed() {
		return arTextProposed05
	}
	return arTextPublished
}

func (m *arManifest) typeFor(v arVector) string {
	if v.PredicateType != "" {
		return v.PredicateType
	}
	return m.PredicateType
}

type arVector struct {
	ID            string `json:"id"`
	DraftID       string `json:"draftId"`
	Kind          string `json:"kind"`
	File          string `json:"file"`
	Parent        string `json:"parent"`
	PredicateType string `json:"predicateType"`
	Expected      struct {
		// A pointer, because an indeterminate member must carry no verdict at
		// all and an absent field has to be told apart from an empty one.
		Verdict     *string   `json:"verdict"`
		Codes       []string  `json:"codes"`
		DerivedTier *string   `json:"derivedTier"`
		Dating      *arDating `json:"dating"`
		WithinLimit *bool     `json:"withinLimit"`
		Set         *struct {
			Verdict     string       `json:"verdict"`
			Codes       []string     `json:"codes"`
			WithinLimit []*bool      `json:"withinLimit"`
			Missing     []arSeqPoint `json:"missing"`
		} `json:"set"`
	} `json:"expected"`
	Readings []struct {
		Verdict string `json:"verdict"`
	} `json:"readings"`
	// Proposed is present on a member that tests a rule only text proposed for
	// the next revision states. No published revision supports its verdict, so
	// this reader, written from the published text, is not scored on it.
	Proposed json.RawMessage `json:"proposed"`
}

// proposed reports whether the member tests proposed text rather than a
// published revision.
func (v arVector) proposed() bool { return len(v.Proposed) > 0 }

// Judge scores every published member on this reader's verdict and every
// proposed member on what the corpus claims of it whatever its text: a known
// accept parent, readable bytes and an identifier that recomputes from them.
func (auditRecord) Judge(dir string, raw []byte) (*Result, error) {
	return arJudge(dir, raw)
}

// arJudge judges every member under the text it is labelled with
// (arManifest.textFor): this reader implements both texts, so a member whose
// declared verdict its own text does not give fails, a published one above all.
func arJudge(dir string, raw []byte) (*Result, error) {
	var manifest arManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	byID := map[string]arVector{}
	for _, v := range manifest.Vectors {
		byID[v.ID] = v
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(manifest.Vectors))
	files := make([]string, 0, len(manifest.Vectors))
	for _, v := range manifest.Vectors {
		member := Member{ID: v.ID, Kind: v.Kind}
		if seen[v.ID] {
			member.Findings = append(member.Findings, "duplicate identifier")
		}
		seen[v.ID] = true
		ids, files = append(ids, v.ID), append(files, v.File)
		member.Findings = append(member.Findings, arJudgeMember(dir, &manifest, v, byID)...)
		result.Members = append(result.Members, member)
	}
	result.Findings = arCorpusFindings(dir, &manifest, ids, files)
	return result, nil
}

func arJudgeMember(dir string, manifest *arManifest, v arVector, byID map[string]arVector) []string {
	label := v.DraftID
	var findings []string
	if v.Kind == "reject" && byID[v.Parent].Kind != "accept" {
		findings = append(findings, label+": names no accept parent")
	}
	body, err := readIn(dir, v.File)
	if err != nil {
		return append(findings, label+": the member file cannot be read")
	}
	if idFromBytes(body) != v.ID {
		findings = append(findings, label+": identifier does not recompute from the member's own bytes")
	}
	if v.Expected.Dating != nil {
		report, dated := arVerifyRetained(body, manifest.typeFor(v), manifest.Keys.Observer.PublicKey,
			manifest.textFor(v), arHeads(manifest), "")
		findings = append(findings, arDeclaredFindings(label, v, report)...)
		if !dated.equal(*v.Expected.Dating) {
			findings = append(findings, fmt.Sprintf("%s: expected dating %+v, got %+v", label, *v.Expected.Dating, dated))
		}
		return findings
	}
	if v.Expected.Set != nil {
		return append(findings, arSetFindings(label, manifest, v, body)...)
	}
	report := arVerify(body, manifest.typeFor(v), manifest.Keys.Observer.PublicKey, manifest.textFor(v), "")
	switch v.Kind {
	case "accept", "reject":
		findings = append(findings, arDeclaredFindings(label, v, report)...)
		if v.Kind == "accept" {
			findings = append(findings, arLimitFindings(label, v, body)...)
		}
	case "indeterminate":
		var allowed []string
		for _, reading := range v.Readings {
			allowed = append(allowed, reading.Verdict)
		}
		sort.Strings(allowed)
		if v.Expected.Verdict != nil {
			findings = append(findings, label+": declared indeterminate and pins expected.verdict beside "+
				"readings, so a scorer reading that field marks a listed reading wrong")
		} else if len(allowed) < 2 {
			findings = append(findings, label+": declared indeterminate and names fewer than two readings")
		} else if !arContains(allowed, report.verdict) {
			findings = append(findings, fmt.Sprintf("%s: this rail took %q, outside %v", label, report.verdict, allowed))
		}
	default:
		findings = append(findings, fmt.Sprintf("%s: kind %q is not one this rail replays", label, v.Kind))
	}
	return findings
}

func arDeclaredFindings(label string, v arVector, report arReport) []string {
	declared := ""
	if v.Expected.Verdict != nil {
		declared = *v.Expected.Verdict
	}
	if report.verdict != declared {
		return []string{fmt.Sprintf("%s: expected %s, got %s [%s]", label, declared, report.verdict, report.code)}
	}
	want := strings.Join(v.Expected.Codes, ",")
	if want != report.code {
		return []string{fmt.Sprintf("%s: expected codes [%s], got [%s]", label, want, report.code)}
	}
	if report.verdict == "valid" && (v.Expected.DerivedTier == nil || *v.Expected.DerivedTier != report.tier) {
		return []string{fmt.Sprintf("%s: expected derivedTier differs from recomputed %q", label, report.tier)}
	}
	return nil
}

func arCorpusFindings(dir string, manifest *arManifest, ids, files []string) []string {
	var findings []string
	measured := map[string]int{}
	for _, v := range manifest.Vectors {
		measured[v.Kind]++
	}
	if bad := countsDisagree(manifest.Counts, measured); bad != "" {
		findings = append(findings, bad)
	}
	for algorithm, constant := range arEmptyTree {
		if manifest.EmptyTree[algorithm] != constant {
			findings = append(findings, "the manifest's "+algorithm+" empty-tree constant is not the one this rail computes")
		}
	}
	digest, err := orderedCorpusDigest(dir, ids, files)
	if err != nil {
		findings = append(findings, "the corpus digest could not be recomputed: "+err.Error())
	} else if digest != manifest.CorpusDigest {
		findings = append(findings, "corpusDigest does not match the member files on disk")
	}
	return findings
}
