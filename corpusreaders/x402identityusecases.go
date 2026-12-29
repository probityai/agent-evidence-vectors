package corpusreaders

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

func init() { register(x402IdentityUseCases{}) }

// x402IdentityUseCases judges corpora/vectors-x402-identity-wg-use-cases/: three use
// cases of the x402 identity working group (issues 8, 13 and 25), each a record a
// relying party keeps. A member is refused when the evidence it carries contradicts
// the use case, indeterminate when evidence the use case needs is absent, and
// accepted otherwise. The rules, their order and the reading of the bytes are those of
// packaging/agent_evidence_vectors/x402identityusecases.py: an unreadable record is the
// verdict record_unreadable, never an error; a time is read only in one RFC 3339
// profile and compared as an instant; a party identifier is read with surrounding white
// space removed, only when the rest is printable ASCII, and with ASCII letters lower-cased.
// The authority rules of the order kind
// are decided by the authority-at-dispatch reader (atdDecide), called on the member's
// authority.json after this reader has checked that record's shape.
type x402IdentityUseCases struct{}

func (x402IdentityUseCases) Suite() string { return "x402-identity-wg-use-cases/v1" }

const (
	xiUnreadable = "record_unreadable"
	xiMaxDepth   = 64
	// xiAgeBoundSeconds is the largest whole number of seconds a time.Duration holds: the
	// decision time and the evidence observation time may be no further apart.
	xiAgeBoundSeconds = 9223372036
	// xiWhiteSpace is the Unicode White_Space set, written out as the Python reader writes it.
	xiWhiteSpace = "\t\n\v\f\r \u0085          " +
		"       　"
)

var (
	xiIJSONMax = big.NewInt(1<<53 - 1)
	xiTimeRE   = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})` +
		`(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$`)
	xiAuthorityNames = xiLowerIndex("contractId", "decisionTime", "approvedAction", "tool", "target",
		"payloadSha256", "dispatch", "payloadFile", "delegation", "grantId", "scope", "notBefore",
		"expiresAt", "authorityEvidence", "evidenceAgeSeconds", "maxAgeSeconds", "observedAt",
		"revokedGrants", "revokedAt")
	xiUnreadableVerdict = rlExpected{Decision: "rejected", Reason: xiUnreadable}
)

// xiIgnorableRanges is every Default_Ignorable_Code_Point of Unicode 15.1, written out as
// the Python reader's IGNORABLE_RANGES, never read from a library property, so the two agree
// whatever Unicode version each runtime ships.
var xiIgnorableRanges = [][2]rune{
	{0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160},
	{0x17B4, 0x17B5}, {0x180B, 0x180F}, {0x200B, 0x200F}, {0x202A, 0x202E},
	{0x2060, 0x206F}, {0x3164, 0x3164}, {0xFE00, 0xFE0F}, {0xFEFF, 0xFEFF},
	{0xFFA0, 0xFFA0}, {0xFFF0, 0xFFF8}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
	{0xE0000, 0xE0FFF},
}

var xiIndeterminate = map[string]bool{
	"decision_field_missing":            true,
	"employment_record_absent":          true,
	"key_history_absent":                true,
	"chain_link_validity_missing":       true,
	"claim_time_missing":                true,
	"identity_claim_issuer_signed_only": true,
	"completeness_commitment_absent":    true,
	"legal_identity_unresolved":         true,
}

var xiAcceptReason = map[string]string{
	"accountability-pair":      "pair_joins",
	"authority-at-transaction": "authority_held_at_transaction",
	"demonstration":            "demonstration_holds",
}

// xiCtx is what a rule reads besides the case record.
type xiCtx struct {
	dir       string
	authority map[string]any
}

type xiRule struct {
	code  string
	fires func(c *xiCtx, record any) bool
}

func xiLowerIndex(names ...string) map[string]string {
	out := map[string]string{}
	for _, name := range names {
		out[xiASCIILower(name)] = name
	}
	return out
}

func xiASCIILower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Reading bytes.

// xiHex4 reads the four hex digits of a \u escape starting at body[at].
func xiHex4(body []byte, at int) (int, bool) {
	if at+4 > len(body) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(body[at:at+4]), 16, 32)
	return int(v), err == nil
}

func xiSurrogate(r int, low bool) bool {
	if low {
		return r >= 0xDC00 && r <= 0xDFFF
	}
	return r >= 0xD800 && r <= 0xDBFF
}

// xiEscapeEnd returns the index of the last byte of the escape at body[i] (a backslash in
// a string), and false for a \u escape that is half of no surrogate pair, which CPython
// keeps as a lone surrogate and Go turns into U+FFFD.
func xiEscapeEnd(body []byte, i int) (int, bool) {
	if i+1 >= len(body) || body[i+1] != 'u' {
		return i + 1, true
	}
	r, ok := xiHex4(body, i+2)
	if !ok || (!xiSurrogate(r, false) && !xiSurrogate(r, true)) {
		return i + 5, true
	}
	if xiSurrogate(r, true) || i+7 >= len(body) || body[i+6] != '\\' || body[i+7] != 'u' {
		return 0, false
	}
	low, ok := xiHex4(body, i+8)
	return i + 11, ok && xiSurrogate(low, true)
}

// xiScan refuses a lone surrogate escape and nesting deeper than xiMaxDepth.
func xiScan(body []byte) bool {
	depth, inString := 0, false
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case inString && c == '\\':
			end, ok := xiEscapeEnd(body, i)
			if !ok {
				return false
			}
			i = end
		case c == '"':
			inString = !inString
		case inString:
		case c == '[' || c == '{':
			depth++
			if depth > xiMaxDepth {
				return false
			}
		case c == ']' || c == '}':
			depth--
		}
	}
	return true
}

// xiNumbersOK holds every number to the I-JSON range the Python reader holds it to.
func xiNumbersOK(v any) bool {
	switch value := v.(type) {
	case json.Number:
		s := value.String()
		if !strings.ContainsAny(s, ".eE") {
			n, ok := new(big.Int).SetString(s, 10)
			return ok && n.CmpAbs(xiIJSONMax) <= 0
		}
		// A token past a double's range parses to an infinity, which strictjson refuses; one
		// below it parses to zero, which both readers keep.
		f, _ := strconv.ParseFloat(s, 64)
		return !math.IsInf(f, 0)
	case []any:
		for _, item := range value {
			if !xiNumbersOK(item) {
				return false
			}
		}
	case map[string]any:
		for _, item := range value {
			if !xiNumbersOK(item) {
				return false
			}
		}
	}
	return true
}

// xiReadJSON is the file's value, or false when the shared profile does not read it.
func xiReadJSON(dir, name string) (any, bool) {
	body, err := readIn(dir, name)
	if err != nil || !utf8.Valid(body) || !xiScan(body) {
		return nil, false
	}
	value, err := decodeJSONNumbers(body)
	if err != nil || !xiNumbersOK(value) {
		return nil, false
	}
	return value, true
}

// Values.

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

// xiParty is a party identifier as compared, and false for a non-string, a blank one, or
// one holding a character outside printable ASCII once surrounding white space is removed.
func xiParty(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.Trim(s, xiWhiteSpace)
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return "", false
		}
	}
	return xiASCIILower(s), true
}

// xiParties is the readable parties, and whether v is a list every entry of which is readable.
func xiParties(v any) (map[string]bool, bool) {
	out := map[string]bool{}
	list, isList := v.([]any)
	allRead := isList
	for _, item := range list {
		if p, ok := xiParty(item); ok {
			out[p] = true
		} else {
			allRead = false
		}
	}
	return out, allRead
}

// xiIgnorable reports whether r is White_Space or a Default_Ignorable_Code_Point.
func xiIgnorable(r rune) bool {
	if strings.ContainsRune(xiWhiteSpace, r) {
		return true
	}
	for _, span := range xiIgnorableRanges {
		if span[0] <= r && r <= span[1] {
			return true
		}
	}
	return false
}

func xiIntegerToken(n json.Number) bool { return !strings.ContainsAny(n.String(), ".eE") }

func xiSameNumber(a, b json.Number) bool {
	if xiIntegerToken(a) != xiIntegerToken(b) {
		return false
	}
	if xiIntegerToken(a) {
		x, okX := new(big.Int).SetString(a.String(), 10)
		y, okY := new(big.Int).SetString(b.String(), 10)
		return okX && okY && x.Cmp(y) == 0
	}
	x, errX := strconv.ParseFloat(a.String(), 64)
	y, errY := strconv.ParseFloat(b.String(), 64)
	return errX == nil && errY == nil && x == y
}

// xiSame is JSON equality that keeps types apart, as the Python reader's _same does.
func xiSame(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		return ok && xiSameNumber(x, y)
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !xiSame(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			if w, present := y[k]; !present || !xiSame(v, w) {
				return false
			}
		}
		return true
	}
	return a == b
}

// Times.

type xiInstant struct {
	sec  int64
	frac string
}

func xiDaysIn(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

func xiDaysFromCivil(year, month, day int) int64 {
	if month <= 2 {
		year--
	}
	era := year / 400
	yoe := year - era*400
	shift := 9
	if month > 2 {
		shift = -3
	}
	doy := (153*(month+shift)+2)/5 + day - 1
	return int64(era)*146097 + int64(yoe*365+yoe/4-yoe/100+doy) - 719468
}

func xiFields(m []string, from, to int) []int {
	out := make([]int, 0, to-from)
	for i := from; i < to; i++ {
		n, _ := strconv.Atoi(m[i])
		out = append(out, n)
	}
	return out
}

func xiOffset(m []string) (int64, bool) {
	if m[8] == "" {
		return 0, true
	}
	hm := xiFields(m, 9, 11)
	if hm[0] > 23 || hm[1] > 59 {
		return 0, false
	}
	offset := int64(hm[0]*3600 + hm[1]*60)
	if m[8] == "-" {
		offset = -offset
	}
	return offset, true
}

func xiCalendarOK(f []int) bool {
	year, month, day := f[0], f[1], f[2]
	if year < 1 || month < 1 || month > 12 || day < 1 || day > xiDaysIn(year, month) {
		return false
	}
	return f[3] <= 23 && f[4] <= 59 && f[5] <= 59
}

// xiInstantOf reads a time in the shared grammar, and false for any other value.
func xiInstantOf(v any) (xiInstant, bool) {
	s, ok := v.(string)
	if !ok {
		return xiInstant{}, false
	}
	m := xiTimeRE.FindStringSubmatch(s)
	if m == nil {
		return xiInstant{}, false
	}
	f := xiFields(m, 1, 7)
	offset, ok := xiOffset(m)
	if !ok || !xiCalendarOK(f) {
		return xiInstant{}, false
	}
	sec := xiDaysFromCivil(f[0], f[1], f[2])*86400 + int64(f[3]*3600+f[4]*60+f[5]) - offset
	return xiInstant{sec: sec, frac: strings.TrimRight(m[7], "0")}, true
}

func xiLater(a, b xiInstant) bool {
	if a.sec != b.sec {
		return a.sec > b.sec
	}
	width := max(len(a.frac), len(b.frac))
	return a.frac+strings.Repeat("0", width-len(a.frac)) > b.frac+strings.Repeat("0", width-len(b.frac))
}

// xiAfter reports whether later is a readable time after the readable time earlier.
func xiAfter(later, earlier any) bool {
	l, okL := xiInstantOf(later)
	e, okE := xiInstantOf(earlier)
	return okL && okE && xiLater(l, e)
}

func xiReadable(v any) bool {
	_, ok := xiInstantOf(v)
	return ok
}

// accountability-pair (issue 8).

func xiDecisionRecord(r any) map[string]any   { return rlMap(rlGet(r, "decisionRecord")) }
func xiSettlementRecord(r any) map[string]any { return rlMap(rlGet(r, "settlementRecord")) }

func xiWithout(record map[string]any, key string) map[string]any {
	out := map[string]any{}
	for k, v := range record {
		if k != key {
			out[k] = v
		}
	}
	return out
}

// xiDigestMismatch: rlDigest refuses a float, so a record holding one has no shared digest.
func xiDigestMismatch(record map[string]any) bool {
	declared, _ := record["digest"].(string)
	return declared == "" || declared != rlDigest(xiWithout(record, "digest"))
}

var xiDecisionFields = []string{
	"attestation.jti", "attestation.keyId", "revocationState.listVersion",
	"revocationState.checkedAt", "policy.version", "policy.runningState", "decision", "actionTime",
}

func xiPairDigest(_ *xiCtx, r any) bool {
	return xiDigestMismatch(xiDecisionRecord(r)) || xiDigestMismatch(xiSettlementRecord(r))
}

func xiPairAttestation(_ *xiCtx, r any) bool {
	before, after := rlGet(xiDecisionRecord(r), "attestation"), rlGet(xiSettlementRecord(r), "attestation")
	return xiPresent(before) && xiPresent(after) && !xiSame(before, after)
}

func xiPairStatus(_ *xiCtx, r any) bool {
	d := xiDecisionRecord(r)
	return xiAfter(rlGet(d, "revocationState.checkedAt"), rlGet(d, "actionTime"))
}

func xiPairFieldMissing(_ *xiCtx, r any) bool {
	d := xiDecisionRecord(r)
	for _, path := range xiDecisionFields {
		if !xiPresent(rlGet(d, path)) {
			return true
		}
	}
	if !xiReadable(rlGet(d, "actionTime")) || !xiReadable(rlGet(d, "revocationState.checkedAt")) {
		return true
	}
	return !xiPresent(rlGet(xiSettlementRecord(r), "attestation"))
}

func xiPair() []xiRule {
	return []xiRule{
		{"record_digest_mismatch", xiPairDigest},
		{"attestation_not_shared", xiPairAttestation},
		{"status_read_after_transaction", xiPairStatus},
		{"decision_field_missing", xiPairFieldMissing},
	}
}

// authority-at-transaction (issue 13).

func xiWholeTime(v any) bool {
	s, ok := v.(string)
	return ok && !strings.Contains(s, ".") && xiReadable(s)
}

func xiNumber(v any) bool {
	_, ok := v.(json.Number)
	return ok
}

func xiStrings(v any, names ...string) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, name := range names {
		if _, isString := m[name].(string); !isString {
			return false
		}
	}
	return true
}

func xiASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// xiNamesUnreadable: a member name that is not ASCII, two names equal but for case, or a
// name equal but for case to one atdRecord decodes, which encoding/json would match to it.
func xiNamesUnreadable(v any) bool {
	switch value := v.(type) {
	case []any:
		for _, item := range value {
			if xiNamesUnreadable(item) {
				return true
			}
		}
	case map[string]any:
		seen := map[string]bool{}
		for name, item := range value {
			lowered := xiASCIILower(name)
			canon, known := xiAuthorityNames[lowered]
			if !xiASCII(name) || seen[lowered] || (known && canon != name) || xiNamesUnreadable(item) {
				return true
			}
			seen[lowered] = true
		}
	}
	return false
}

func xiBareFile(v any, dir string) bool {
	name, ok := v.(string)
	if !ok || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	info, err := os.Lstat(filepath.Join(dir, name))
	return err == nil && info.Mode().IsRegular()
}

func xiHopReadable(v any) bool {
	if !xiStrings(v, "grantId") {
		return false
	}
	scope, ok := rlGet(v, "scope").([]any)
	if !ok {
		return false
	}
	for _, s := range scope {
		if _, isString := s.(string); !isString {
			return false
		}
	}
	return xiWholeTime(rlGet(v, "notBefore")) && xiWholeTime(rlGet(v, "expiresAt"))
}

func xiEvidenceReadable(v any) bool {
	evidence, ok := v.(map[string]any)
	if !ok || !xiWholeTime(evidence["observedAt"]) ||
		!xiNumber(evidence["evidenceAgeSeconds"]) || !xiNumber(evidence["maxAgeSeconds"]) {
		return false
	}
	revoked, present := evidence["revokedGrants"]
	if !present {
		return true
	}
	entries, ok := revoked.([]any)
	if !ok {
		return false
	}
	for _, entry := range entries {
		if !xiStrings(entry, "grantId") || !xiWholeTime(rlGet(entry, "revokedAt")) {
			return false
		}
	}
	return true
}

// xiAgeOutOfRange: the decision time and the evidence observation time further apart than
// a time.Duration holds, counted in whole seconds, never through time.Sub.
func xiAgeOutOfRange(a map[string]any) bool {
	decided, okD := xiInstantOf(a["decisionTime"])
	observed, okO := xiInstantOf(rlGet(a, "authorityEvidence.observedAt"))
	if !okD || !okO {
		return true
	}
	gap := decided.sec - observed.sec
	return gap > xiAgeBoundSeconds || gap < -xiAgeBoundSeconds
}

// xiAuthorityUnreadable mirrors the Python reader's authority_unreadable: the record the
// two authority-at-dispatch readers would read differently, or that would fail one of them.
func xiAuthorityUnreadable(c *xiCtx) bool {
	a := c.authority
	if contract, present := a["contractId"]; present {
		if _, ok := contract.(string); !ok {
			return true
		}
	}
	hops, ok := a["delegation"].([]any)
	if !ok || len(hops) == 0 || xiNamesUnreadable(a) || !xiWholeTime(a["decisionTime"]) ||
		!xiStrings(a["approvedAction"], "tool", "target", "payloadSha256") ||
		!xiStrings(a["dispatch"], "tool", "target", "payloadFile") ||
		!xiBareFile(rlGet(a, "dispatch.payloadFile"), c.dir) ||
		!xiEvidenceReadable(a["authorityEvidence"]) || xiAgeOutOfRange(a) {
		return true
	}
	for _, hop := range hops {
		if !xiHopReadable(hop) {
			return true
		}
	}
	return false
}

// xiDispatchDecision runs the authority-at-dispatch reader; false when the record is unreadable.
func xiDispatchDecision(c *xiCtx) (scDecision, bool) {
	if xiAuthorityUnreadable(c) {
		return scDecision{}, false
	}
	var record atdRecord
	if err := scReadJSON(c.dir, "authority.json", &record); err != nil {
		return scDecision{}, false
	}
	dispatched, err := readIn(c.dir, record.Dispatch.PayloadFile)
	if err != nil {
		return scDecision{}, false
	}
	body, err := readIn(c.dir, "authority.json")
	if err != nil {
		return scDecision{}, false
	}
	got, err := atdDecide(record, atdMatchesApproval(record, dispatched), atdRestoreNotRechecked(body, record.Evidence.ObservedAt))
	return got, err == nil
}

func xiHops(c *xiCtx) []map[string]any {
	var hops []map[string]any
	for _, hop := range rlList(c.authority["delegation"]) {
		if m, ok := hop.(map[string]any); ok {
			hops = append(hops, m)
		}
	}
	return hops
}

// xiEmployment is the employment object when it names the chain's person hop.
func xiEmployment(c *xiCtx, r any) (map[string]any, bool) {
	employment, ok := rlGet(r, "employment").(map[string]any)
	if !ok {
		return nil, false
	}
	hops := xiHops(c)
	if len(hops) == 0 {
		return nil, false
	}
	chainPerson, okChain := hops[0]["grantee"].(string)
	person, okPerson := employment["person"].(string)
	return employment, okChain && okPerson && person == chainPerson
}

// xiOrderStatus: a status or link read after the order, or a grant signed after it.
func xiOrderStatus(c *xiCtx, r any) bool {
	when := c.authority["decisionTime"]
	if xiAfter(rlGet(c.authority, "authorityEvidence.observedAt"), when) {
		return true
	}
	for _, link := range rlList(rlGet(r, "links")) {
		if xiAfter(rlGet(link, "verifiedAt"), when) {
			return true
		}
	}
	for _, signature := range xiSignatures(r) {
		if xiAfter(signature["signedAt"], when) {
			return true
		}
	}
	return false
}

// xiAuthorizerLeft: only a missing endedAt means still employed.
func xiAuthorizerLeft(c *xiCtx, r any) bool {
	employment, ok := xiEmployment(c, r)
	if !ok {
		return false
	}
	if _, present := employment["endedAt"]; !present {
		return false
	}
	end, okEnd := xiInstantOf(employment["endedAt"])
	decided, okDecided := xiInstantOf(c.authority["decisionTime"])
	return !okEnd || !okDecided || !xiLater(end, decided)
}

// xiChainRoot: the delegation is not one chain from a business through a person to agents,
// each hop after the first granted by the previous hop's grantee to an agent.
func xiChainRoot(c *xiCtx, _ any) bool {
	hops := xiHops(c)
	if len(hops) < 2 {
		return true
	}
	business, person := rlStr(hops[0]["grantor"]), rlStr(hops[0]["grantee"])
	agent := rlStr(hops[len(hops)-1]["grantee"])
	if !strings.HasPrefix(business, "business:") || !strings.HasPrefix(person, "person:") ||
		!strings.HasPrefix(agent, "agent:") || business == person || person == agent || business == agent {
		return true
	}
	for i := 1; i < len(hops); i++ {
		if rlStr(hops[i]["grantor"]) != rlStr(hops[i-1]["grantee"]) ||
			!strings.HasPrefix(rlStr(hops[i]["grantee"]), "agent:") {
			return true
		}
	}
	return false
}

func xiSignatures(r any) []map[string]any {
	var out []map[string]any
	for _, s := range rlList(rlGet(r, "signatures")) {
		if m, ok := s.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func xiWindow(r any, signature map[string]any) (map[string]any, bool) {
	key, ok := signature["keyId"].(string)
	if !ok {
		return nil, false
	}
	window, ok := rlMap(rlGet(r, "keys"))[key].(map[string]any)
	return window, ok
}

func xiSignedOutsideWindow(window map[string]any, signed xiInstant) bool {
	start, okF := xiInstantOf(window["validFrom"])
	end, okU := xiInstantOf(window["validUntil"])
	return !okF || !okU || xiLater(start, signed) || !xiLater(end, signed)
}

// xiKeyNotValid: a signature with no readable signing time, or one made outside its key's
// window; the signing time is read before the window is looked up.
func xiKeyNotValid(_ *xiCtx, r any) bool {
	for _, signature := range xiSignatures(r) {
		signed, ok := xiInstantOf(signature["signedAt"])
		if !ok {
			return true
		}
		if window, ok := xiWindow(r, signature); ok && xiSignedOutsideWindow(window, signed) {
			return true
		}
	}
	return false
}

func xiEmploymentAbsent(c *xiCtx, r any) bool {
	_, ok := xiEmployment(c, r)
	return !ok
}

func xiKeyHistoryAbsent(c *xiCtx, r any) bool {
	for _, signature := range rlList(rlGet(r, "signatures")) {
		if !xiStrings(signature, "grantId") {
			return true
		}
	}
	signed := map[string]bool{}
	for _, signature := range xiSignatures(r) {
		if _, ok := xiWindow(r, signature); !ok {
			return true
		}
		if grant, ok := signature["grantId"].(string); ok {
			signed[grant] = true
		}
	}
	for _, hop := range xiHops(c) {
		if grant, ok := hop["grantId"].(string); !ok || !signed[grant] {
			return true
		}
	}
	return false
}

// xiLinkMissing: any link that is not a grant with a readable verification time, or a hop
// with no such link.
func xiLinkMissing(c *xiCtx, r any) bool {
	verified := map[string]bool{}
	for _, link := range rlList(rlGet(r, "links")) {
		grant, ok := rlGet(link, "grantId").(string)
		if _, isMap := link.(map[string]any); !isMap || !ok || !xiReadable(rlGet(link, "verifiedAt")) {
			return true
		}
		verified[grant] = true
	}
	for _, hop := range xiHops(c) {
		if grant, ok := hop["grantId"].(string); !ok || !verified[grant] {
			return true
		}
	}
	return false
}

func xiOrder() []xiRule {
	return []xiRule{
		{"status_read_after_transaction", xiOrderStatus},
		// The authority-at-dispatch checks run here (see xiDecide).
		{"authorizer_left_before_transaction", xiAuthorizerLeft},
		{"chain_root_not_business", xiChainRoot},
		{"key_not_valid_at_signing", xiKeyNotValid},
		{"employment_record_absent", xiEmploymentAbsent},
		{"key_history_absent", xiKeyHistoryAbsent},
		{"chain_link_validity_missing", xiLinkMissing},
	}
}

// demonstration (issue 25).

func xiClaims(r any) []any { return rlList(rlGet(r, "claims")) }

// xiClaimed: completeness is claimed unless it is an object whose claimed is JSON false.
func xiClaimed(r any) bool {
	done, isMap := rlGet(r, "completeness").(map[string]any)
	if !isMap {
		return true
	}
	b, isBool := done["claimed"].(bool)
	return !isBool || b
}

func xiDemoStatus(_ *xiCtx, r any) bool {
	for _, claim := range xiClaims(r) {
		if xiAfter(rlGet(claim, "observedAt"), rlGet(r, "transactionTime")) {
			return true
		}
	}
	return false
}

func xiByParty(_ *xiCtx, r any) bool {
	done := rlMap(rlGet(r, "completeness"))
	committer, ok := xiParty(done["committedBy"])
	parties, _ := xiParties(done["parties"])
	return xiClaimed(r) && ok && parties[committer]
}

func xiBindingUnmarked(_ *xiCtx, r any) bool {
	legal := rlGet(r, "accountable.legalIdentity")
	basis := rlStr(rlGet(legal, "basis"))
	return xiPresent(legal) && basis != "verified" && basis != "declared"
}

func xiClaimTimeMissing(_ *xiCtx, r any) bool {
	claims := xiClaims(r)
	if !xiReadable(rlGet(r, "transactionTime")) || len(claims) == 0 {
		return true
	}
	for _, claim := range claims {
		if !xiReadable(rlGet(claim, "observedAt")) {
			return true
		}
	}
	return false
}

// xiIssuerOnly: a claim with no readable issuer, or no readable corroborator other than it.
func xiIssuerOnly(_ *xiCtx, r any) bool {
	for _, claim := range xiClaims(r) {
		if _, isMap := claim.(map[string]any); !isMap {
			return true
		}
		issuer, ok := xiParty(rlGet(claim, "assertedBy"))
		if !ok {
			return true
		}
		corroborators, _ := xiParties(rlGet(claim, "corroboratedBy"))
		others := false
		for party := range corroborators {
			others = others || party != issuer
		}
		if !others {
			return true
		}
	}
	return false
}

func xiUncommitted(_ *xiCtx, r any) bool {
	done := rlMap(rlGet(r, "completeness"))
	_, committed := xiParty(done["committedBy"])
	parties, allRead := xiParties(done["parties"])
	return xiClaimed(r) && (!committed || len(parties) == 0 || !allRead)
}

// xiLegalUnresolved: no name, or one of nothing but White_Space and Default_Ignorable code points.
func xiLegalUnresolved(_ *xiCtx, r any) bool {
	name, ok := rlGet(r, "accountable.legalIdentity.name").(string)
	if !ok {
		return true
	}
	for _, char := range name {
		if !xiIgnorable(char) {
			return false
		}
	}
	return true
}

func xiDemonstration() []xiRule {
	return []xiRule{
		{"status_read_after_transaction", xiDemoStatus},
		{"completeness_committed_by_party", xiByParty},
		{"binding_basis_unmarked", xiBindingUnmarked},
		{"claim_time_missing", xiClaimTimeMissing},
		{"identity_claim_issuer_signed_only", xiIssuerOnly},
		{"completeness_commitment_absent", xiUncommitted},
		{"legal_identity_unresolved", xiLegalUnresolved},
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

// xiDecide is the verdict for one record; every failure to read is a verdict, never an error.
func xiDecide(caseDir string, record any) rlExpected {
	object, ok := record.(map[string]any)
	if !ok {
		return xiUnreadableVerdict
	}
	kind, _ := object["kind"].(string)
	rules, known := xiRules(kind)
	if !known {
		return rlExpected{Decision: "rejected", Reason: "kind_unknown"}
	}
	c := &xiCtx{dir: caseDir}
	if kind == "authority-at-transaction" {
		authority, ok := xiReadJSON(caseDir, "authority.json")
		m, isMap := authority.(map[string]any)
		if !ok || !isMap {
			return xiUnreadableVerdict
		}
		c.authority = m
	}
	for _, rule := range rules {
		if rule.fires(c, object) {
			if xiIndeterminate[rule.code] {
				return rlExpected{Decision: "indeterminate", Reason: rule.code}
			}
			return rlExpected{Decision: "rejected", Reason: rule.code}
		}
		if kind == "authority-at-transaction" && rule.code == "status_read_after_transaction" {
			got, ok := xiDispatchDecision(c)
			if !ok {
				return xiUnreadableVerdict
			}
			if got.Decision != "allow" {
				return rlExpected{Decision: "rejected", Reason: got.Reason}
			}
		}
	}
	return rlExpected{Decision: "accepted", Reason: xiAcceptReason[kind]}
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
	got := xiUnreadableVerdict
	if record, ok := xiReadJSON(caseDir, "case.json"); ok {
		got = xiDecide(caseDir, record)
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	if got.Reason == "kind_unknown" {
		findings = append(findings, "case.json names a kind this reader does not know")
	}
	return findings
}
