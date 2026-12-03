package corpusreaders

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() { register(ownerChecks{}) }

// ownerChecks judges corpora/vectors-owner-checks/, the Go port of that
// corpus's check_vectors.py. An identity provider publishes, for an agent, a
// block of owner checks it says it ran (control of a domain, a GitHub account,
// an email address), each with when it was first verified, when it expires and
// when the provider last read it. A case pins the block's SHA-256 and states the
// assessment: the time of the action, the subject the block must be about, the
// required kinds (sorted, distinct) and the principal expected for each.
//
//  1. A check counts at the action only when firstVerifiedAt <= at < expiresAt;
//     lastReadAt is read for its syntax and never for this rule.
//  2. A github principal binds on the instance host and the numeric account id;
//     the login is renamable and never bound.
//  3. A domain is lowercase ASCII, compared exactly. An email is compared
//     exactly after lowercasing its domain part, which must be ASCII as written.
//  4. Absent is not negative: a required check that is absent, expired or not
//     yet verified leaves the owner not established, never contradicted.
//
// The decision: contradicted/owner_principal_mismatch when a counting check
// names another principal than the pinned one; otherwise not_established with
// owner_block_not_pinned, owner_block_unavailable, owner_block_subject_mismatch
// or the reason of the first required kind not in force; otherwise
// supported/owner_checks_in_force. Input the Python reader refuses with no
// decision is a finding here, never a decision.
type ownerChecks struct{}

func (ownerChecks) Suite() string { return "owner-checks/v1" }

// ocContract is the external-verifier contract the manifest states: the exit
// codes of evaluation_claim.verification_decision (accepted, rejected,
// indeterminate) for supported, contradicted and not_established.
const ocContract = "verifier case.json --json; exit 0 supported, 1 contradicted, " +
	"2 not_established, 2 invalid input with no decision"

var (
	ocKinds = []string{"domain", "email", "github"}
	ocMaxID = new(big.Int).Lsh(big.NewInt(1), 53)
	// ocDomain is the Python reader's _DOMAIN; RE2's $ without the m flag
	// matches only at the end of the text, as re.fullmatch does.
	ocDomain = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)
	ocHex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var ocReasonFor = map[string]string{
	"absent":           "owner_check_absent",
	"expired":          "owner_check_expired_at_action",
	"not_yet_verified": "owner_check_not_yet_verified",
}

type ocVector struct {
	ID       string            `json:"id"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Kinds    map[string]string `json:"kinds"`
}

type ocCheck struct {
	principal string
	first     time.Time
	expires   time.Time
}

type ocAssessment struct {
	at       time.Time
	subject  [2]string
	required []string
	pinned   map[string]string
}

func (ownerChecks) Judge(dir string, raw []byte) (*Result, error) {
	var manifest struct {
		scManifest
		VerifierContract string `json:"verifierContract"`
	}
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	if manifest.VerifierContract != ocContract {
		result.Findings = append(result.Findings, fmt.Sprintf(
			"the manifest states the verifier contract %q, the reader holds %q",
			manifest.VerifierContract, ocContract))
	}
	ids := map[string]bool{}
	for _, entry := range manifest.Vectors {
		var v ocVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		ids[v.ID] = true
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		if _, err := ibFileName(v.ID, "id"); err != nil {
			member.Findings = []string{err.Error()}
		} else {
			member.Findings = ocJudgeMember(filepath.Join(dir, "cases", v.ID), v)
		}
		result.Members = append(result.Members, member)
	}
	if finding := ocCaseDirFinding(dir, ids); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	if finding := scCorpusDigest(manifest.scManifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

// ocCaseDirFinding is the Python check's "case directories do not match manifest".
func ocCaseDirFinding(dir string, ids map[string]bool) string {
	listed, err := os.ReadDir(filepath.Join(dir, "cases"))
	if err != nil {
		return fmt.Sprintf("the case directory cannot be listed: %v", err)
	}
	found := map[string]bool{}
	for _, entry := range listed {
		if entry.IsDir() {
			found[entry.Name()] = true
		}
	}
	if len(found) != len(ids) {
		return "case directories do not match manifest"
	}
	for id := range ids {
		if !found[id] {
			return "case directories do not match manifest"
		}
	}
	return ""
}

func ocJudgeMember(caseDir string, v ocVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	listed, err := os.ReadDir(caseDir)
	if err != nil {
		return append(findings, fmt.Sprintf("the case directory cannot be listed: %v", err))
	}
	for _, entry := range listed {
		if _, declared := v.Files[entry.Name()]; !entry.IsDir() && !declared {
			findings = append(findings, entry.Name()+" is present and not declared")
		}
	}
	got, kinds, err := ocJudge(caseDir)
	if err != nil {
		return append(findings, "the reader cannot read the case: "+err.Error())
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	if !ocSameKinds(kinds, v.Kinds) {
		findings = append(findings, fmt.Sprintf("derived kinds %v, the manifest declares %v", kinds, v.Kinds))
	}
	return findings
}

func ocSameKinds(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// ocJudge is the Python judge(): the decision and the status of every required
// kind, or an error for input the reader cannot read. Each step runs in the
// Python order, so a case both readers refuse is refused at the same step.
func ocJudge(caseDir string) (scDecision, map[string]string, error) {
	caseFile, err := ocReadObject(caseDir, "case.json")
	if err != nil {
		return scDecision{}, nil, err
	}
	a, err := ocReadAssessment(caseFile["assessment"])
	if err != nil {
		return scDecision{}, nil, err
	}
	block, unread, err := ocHeldBlock(caseDir, caseFile)
	if err != nil {
		return scDecision{}, nil, err
	}
	if unread != "" {
		return scDecision{"not_established", unread}, map[string]string{}, nil
	}
	byKind, err := ocChecks(block)
	if err != nil {
		return scDecision{}, nil, err
	}
	subject, err := ocSubject(block["subject"], "block subject")
	if err != nil {
		return scDecision{}, nil, err
	}
	if subject != a.subject {
		return scDecision{"not_established", "owner_block_subject_mismatch"}, map[string]string{}, nil
	}
	kinds := map[string]string{}
	for _, kind := range a.required {
		kinds[kind] = ocKindStatus(byKind[kind], a.at, a.pinned[kind])
	}
	for _, kind := range a.required {
		if kinds[kind] == "mismatch" {
			return scDecision{"contradicted", "owner_principal_mismatch"}, kinds, nil
		}
	}
	for _, kind := range a.required {
		if kinds[kind] != "in_force" {
			return scDecision{"not_established", ocReasonFor[kinds[kind]]}, kinds, nil
		}
	}
	return scDecision{"supported", "owner_checks_in_force"}, kinds, nil
}

func ocKindStatus(checks []ocCheck, at time.Time, pinned string) string {
	if len(checks) == 0 {
		return "absent"
	}
	var counting []ocCheck
	expired := false
	for _, c := range checks {
		if !c.first.After(at) && at.Before(c.expires) {
			counting = append(counting, c)
		}
		expired = expired || !c.expires.After(at)
	}
	switch {
	case len(counting) > 0 && counting[0].principal == pinned:
		return "in_force"
	case len(counting) > 0:
		return "mismatch"
	case expired:
		return "expired"
	default:
		return "not_yet_verified"
	}
}

// ocReadObject reads one strict JSON object, numbers kept as json.Number so an
// account id of 1.0 or 1e3 is not read as the integer 1 or 1000.
func ocReadObject(caseDir, name string) (map[string]any, error) {
	body, err := readIn(caseDir, name)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", name, err)
	}
	value, err := ocDecode(body)
	if err != nil {
		return nil, fmt.Errorf("%s does not parse: %w", name, err)
	}
	return ibObject(value, name)
}

// ocMaxIntDigits is CPython's default limit on the digits of an integer it
// converts from text (sys.get_int_max_str_digits): json.loads refuses a longer
// integer literal with a ValueError, which the Python reader reads as no decision.
const ocMaxIntDigits = 4300

// ocDecode is decodeJSONNumbers plus the two number refusals of the Python
// reader's strictjson.loads that json.Number defers: a float literal that
// overflows to infinity (1e999) and an integer literal longer than CPython
// converts. Without them a member the reader never reads, such as "note": 1e999,
// would leave Go deciding a case Python refuses.
func ocDecode(body []byte) (any, error) {
	value, err := decodeJSONNumbers(body)
	if err != nil {
		return nil, err
	}
	return value, ocNumbersReadable(value)
}

func ocNumbersReadable(value any) error {
	switch v := value.(type) {
	case json.Number:
		text := v.String()
		if strings.ContainsAny(text, ".eE") {
			if f, err := strconv.ParseFloat(text, 64); math.IsInf(f, 0) || (err != nil && !errors.Is(err, strconv.ErrRange)) {
				return fmt.Errorf("number %s overflows to a non-finite value", text)
			}
		} else if len(strings.TrimPrefix(text, "-")) > ocMaxIntDigits {
			return fmt.Errorf("an integer of %d digits exceeds the %d a Python reader converts",
				len(strings.TrimPrefix(text, "-")), ocMaxIntDigits)
		}
	case []any:
		for _, item := range v {
			if err := ocNumbersReadable(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, key := range sortedKeys(v) {
			if err := ocNumbersReadable(v[key]); err != nil {
				return err
			}
		}
	}
	return nil
}

func ocText(value any, what string) (string, error) {
	text, ok := value.(string)
	if !ok || text == "" {
		return "", fmt.Errorf("%s is not a non-empty string", what)
	}
	return text, nil
}

func ocDomainOf(value any, what string) (string, error) {
	text, err := ocText(value, what)
	if err != nil {
		return "", err
	}
	if !ocDomain.MatchString(text) {
		return "", fmt.Errorf("%s %q is not a lowercase ASCII domain", what, text)
	}
	return text, nil
}

// ocEmail keeps the local part as written and lowercases the domain part, which
// must be ASCII as written: strings.ToLower maps DOTTED CAPITAL I to i, and
// Python's str.lower maps KELVIN SIGN to k, so lowercasing first would let the
// two readers accept different domains.
func ocEmail(value any, what string) (string, error) {
	text, err := ocText(value, what)
	if err != nil {
		return "", err
	}
	at := strings.LastIndex(text, "@")
	if at <= 0 {
		return "", fmt.Errorf("%s %q is not an email address", what, text)
	}
	local, domain := text[:at], text[at+1:]
	for i := 0; i < len(domain); i++ {
		if domain[i] >= 0x80 {
			return "", fmt.Errorf("%s %q has a domain part that is not ASCII", what, text)
		}
	}
	lowered, err := ocDomainOf(strings.ToLower(domain), what)
	if err != nil {
		return "", err
	}
	return local + "@" + lowered, nil
}

// ocAccountID is a positive JSON integer below 2^53: a boolean, a fraction and
// an exponent form (1.0, 1e3) are refused, as Python's type(value) is int is.
func ocAccountID(value any, what string) (string, error) {
	number, ok := value.(json.Number)
	if !ok || strings.ContainsAny(number.String(), ".eE") {
		return "", fmt.Errorf("%s %v is not a positive integer below 2^53", what, value)
	}
	n, ok := new(big.Int).SetString(number.String(), 10)
	if !ok || n.Sign() <= 0 || n.Cmp(ocMaxID) >= 0 {
		return "", fmt.Errorf("%s %v is not a positive integer below 2^53", what, value)
	}
	return n.String(), nil
}

// ocPrincipal is the comparable form of a principal of one kind.
func ocPrincipal(kind string, value any, what string) (string, error) {
	switch kind {
	case "domain":
		return ocDomainOf(value, what)
	case "email":
		return ocEmail(value, what)
	}
	account, err := ibObject(value, what)
	if err != nil {
		return "", err
	}
	host, err := ocDomainOf(account["host"], what+".host")
	if err != nil {
		return "", err
	}
	id, err := ocAccountID(account["id"], what+".id")
	if err != nil {
		return "", err
	}
	// A domain holds no '#', so host#id names one account.
	return host + "#" + id, nil
}

func ocSubject(value any, what string) ([2]string, error) {
	subject, err := ibObject(value, what)
	if err != nil {
		return [2]string{}, err
	}
	issuer, err := ocText(subject["issuer"], what+".issuer")
	if err != nil {
		return [2]string{}, err
	}
	name, err := ocText(subject["subject"], what+".subject")
	if err != nil {
		return [2]string{}, err
	}
	return [2]string{issuer, name}, nil
}

func ocIsKind(value any) bool {
	kind, ok := value.(string)
	return ok && slices.Contains(ocKinds, kind)
}

// ocRequired is a non-empty, sorted, distinct list of kind names.
func ocRequired(value any) ([]string, error) {
	list, ok := value.([]any)
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("required %v is not a sorted, distinct list of kinds", value)
	}
	out := make([]string, 0, len(list))
	for i, item := range list {
		if !ocIsKind(item) {
			return nil, fmt.Errorf("required %v is not a sorted, distinct list of kinds", value)
		}
		kind, _ := item.(string)
		if i > 0 && kind <= out[i-1] {
			return nil, fmt.Errorf("required %v is not a sorted, distinct list of kinds", value)
		}
		out = append(out, kind)
	}
	return out, nil
}

func ocReadAssessment(value any) (ocAssessment, error) {
	var a ocAssessment
	assessment, err := ibObject(value, "assessment")
	if err != nil {
		return a, err
	}
	if a.at, err = ibParseInstant(assessment["at"], "assessment.at"); err != nil {
		return a, err
	}
	if a.subject, err = ocSubject(assessment["subject"], "assessment.subject"); err != nil {
		return a, err
	}
	if a.required, err = ocRequired(assessment["required"]); err != nil {
		return a, err
	}
	expected, err := ibObject(assessment["expected"], "assessment.expected")
	if err != nil {
		return a, err
	}
	a.pinned = map[string]string{}
	for _, kind := range a.required {
		if a.pinned[kind], err = ocPrincipal(kind, expected[kind], "expected."+kind); err != nil {
			return a, err
		}
	}
	return a, nil
}

// ocHeldBlock is the pinned block, or the not_established reason it cannot be
// read for. The digest's form and the file name are checked before the pin is
// required, as the Python reader checks them.
func ocHeldBlock(caseDir string, caseFile map[string]any) (map[string]any, string, error) {
	digest, pinned := caseFile["ownerBlockSha256"], caseFile["ownerBlockSha256"] != nil
	text, isText := digest.(string)
	if pinned && (!isText || !ocHex.MatchString(text)) {
		return nil, "", fmt.Errorf("ownerBlockSha256 is not 64 lowercase hex characters")
	}
	name, err := ocText(caseFile["ownerBlock"], "ownerBlock")
	if err != nil {
		return nil, "", err
	}
	if name, err = ibFileName(name, "ownerBlock"); err != nil {
		return nil, "", err
	}
	if !pinned {
		return nil, "owner_block_not_pinned", nil
	}
	if !existsIn(caseDir, name) {
		return nil, "owner_block_unavailable", nil
	}
	body, err := readIn(caseDir, name)
	if err != nil || sha(body) != text {
		return nil, "owner_block_unavailable", nil
	}
	value, err := ocDecode(body)
	if err != nil {
		return nil, "", fmt.Errorf("the owner block cannot be read: %w", err)
	}
	block, err := ibObject(value, "the owner block")
	return block, "", err
}

// ocChecks parses the block's checks by kind; two principals of one kind are refused.
func ocChecks(block map[string]any) (map[string][]ocCheck, error) {
	raw, ok := block["checks"].([]any)
	if !ok {
		return nil, fmt.Errorf("checks is not a list")
	}
	byKind := map[string][]ocCheck{}
	for i, item := range raw {
		what := fmt.Sprintf("check %d", i)
		entry, err := ibObject(item, what)
		if err != nil {
			return nil, err
		}
		if !ocIsKind(entry["kind"]) {
			return nil, fmt.Errorf("%s kind %v is not one of %v", what, entry["kind"], ocKinds)
		}
		kind, _ := entry["kind"].(string)
		c := ocCheck{}
		if c.principal, err = ocPrincipal(kind, entry["principal"], what+" principal"); err != nil {
			return nil, err
		}
		if c.first, err = ibParseInstant(entry["firstVerifiedAt"], what+" firstVerifiedAt"); err != nil {
			return nil, err
		}
		if c.expires, err = ibParseInstant(entry["expiresAt"], what+" expiresAt"); err != nil {
			return nil, err
		}
		if _, err = ibParseInstant(entry["lastReadAt"], what+" lastReadAt"); err != nil {
			return nil, err
		}
		if same := byKind[kind]; len(same) > 0 && same[0].principal != c.principal {
			return nil, fmt.Errorf("two %s checks name different principals", kind)
		}
		byKind[kind] = append(byKind[kind], c)
	}
	return byKind, nil
}
