package corpusreaders

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

func init() { register(paymentChainJoin{}) }

// paymentChainJoin judges corpora/vectors-payment-chain-join/. Each member is
// one agent payment as four records: an approval, an execution receipt, a
// settlement record and an optional outcome record, beside the state the chain
// claims. The reader applies the checks the Python reference reader
// (packaging/agent_evidence_vectors/paymentchainjoin.py) applies, in the same
// order, and names the first that fails:
//
//  1. contract_id_missing; 2. contract_id_unknown;
//  3. record_invalid: the approval, execution and settlement are present, the
//     claim is settled or not_established, and every record present holds on
//     its own terms;
//  4. link_digest_mismatch: each citation carries the digest of the record it
//     names;
//  5. subject_mismatch: one subject, and the approval's payee is the
//     execution's;
//  6. currency_mismatch: every amount in the approval's currency;
//  7. execution_exceeds_approval;
//  8. settlement_amount_differs: the terms and payer-observed amounts are the
//     execution amount;
//  9. outcome_amount_differs: a settled outcome states the payer-observed
//     amount, a partially settled one no more;
//  10. execution_before_approval, settlement_before_execution and
//     outcome_before_settlement;
//  11. outcome_not_proven: a settled claim carries an outcome record.
//
// A chain that passes all eleven is allow with reason chain_consistent.
// Amounts are exact rationals, value / 10^scale, and a digest is the SHA-256
// of what CPython's json.dumps(record, sort_keys=True, separators=(",", ":"),
// ensure_ascii=True) writes for the record as the double profile reads it.
type paymentChainJoin struct{}

const (
	pcjContractID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/payment-chain-join"
	// pcjMaxValueDigits is CPython's limit on the digits int() converts from a
	// string; a longer value raises ValueError, so the Python reader holds the
	// record invalid.
	pcjMaxValueDigits = 4300
)

func (paymentChainJoin) Suite() string { return "payment-chain-join/v1" }

type pcjVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Retained json.RawMessage   `json:"retained"`
}

var (
	pcjKinds    = []string{"approval", "execution", "settlement", "outcome"}
	pcjOutcomes = []string{"settled", "partially_settled", "refused"}
	pcjClaims   = []string{"settled", "not_established"}
	pcjRequired = map[string][]string{
		"approval":   {"approvalId", "subject", "approver", "payee"},
		"execution":  {"receiptId", "subject", "approvalDigest", "payee"},
		"settlement": {"settlementId", "subject", "executionDigest"},
		"outcome":    {"outcomeId", "subject", "approvalDigest", "receiptDigest", "settlingParty"},
	}
	pcjValue = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	// pcjStamp is a full RFC 3339 date-time in UTC: a date, a time to the
	// second with an optional fraction, and Z.
	pcjStamp = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?Z$`)
)

func (paymentChainJoin) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v pcjVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = pcjJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func pcjJudgeMember(caseDir string, v pcjVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	body, err := readIn(caseDir, "record.json")
	if err != nil {
		return append(findings, "record.json cannot be read")
	}
	value, err := decodeStrictJSON(body)
	if err != nil {
		return append(findings, "record.json does not parse: "+err.Error())
	}
	declared, err := decodeStrictJSON(v.Retained)
	if err != nil || !reflect.DeepEqual(pcjRetain(value), declared) {
		findings = append(findings, "retained fields: the record gives something other than the manifest declares")
	}
	if got := pcjDecide(value); got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

// pcjDecideBytes is this reader's answer for the bytes of one record file, the
// answer paymentchainjoin.verify gives in Python; an error where the Python
// reader raises on bytes strictjson refuses.
func pcjDecideBytes(body []byte) (scDecision, error) {
	value, err := decodeStrictJSON(body)
	if err != nil {
		return scDecision{}, err
	}
	return pcjDecide(value), nil
}

// pcjRetain is paymentchainjoin.retained: the claimed state, the outcome kind
// and the approval's payee, each as the record holds it.
func pcjRetain(value any) map[string]any {
	record, _ := value.(map[string]any)
	kept := map[string]any{"claimedState": "", "outcome": "absent", "payee": ""}
	if claim, ok := record["claim"].(map[string]any); ok {
		kept["claimedState"] = pcjGet(claim, "state", "")
	}
	if outcome, ok := record["outcome"].(map[string]any); ok {
		kept["outcome"] = pcjGet(outcome, "outcome", "")
	}
	if approval, ok := record["approval"].(map[string]any); ok {
		kept["payee"] = pcjGet(approval, "payee", "")
	}
	return kept
}

func pcjGet(object map[string]any, key string, absent any) any {
	if value, ok := object[key]; ok {
		return value
	}
	return absent
}

// pcjAmount is one amount, read exactly: its asset code and its value as a
// rational.
type pcjAmount struct {
	code  string
	value *big.Rat
}

func (a pcjAmount) equal(b pcjAmount) bool { return a.code == b.code && a.value.Cmp(b.value) == 0 }

// pcjReadAmount is paymentchainjoin._amount: exactly value, assetCode and
// assetScale, a decimal integer string, a non-empty code and an integer scale
// from 0 to 255.
func pcjReadAmount(item any) (pcjAmount, bool) {
	object, ok := item.(map[string]any)
	if !ok || len(object) != 3 {
		return pcjAmount{}, false
	}
	value, isText := object["value"].(string)
	code, isCode := object["assetCode"].(string)
	scale, isNumber := object["assetScale"].(json.Number)
	if !isText || !pcjValue.MatchString(value) || len(value) > pcjMaxValueDigits || !isCode || code == "" ||
		!isNumber || strings.ContainsAny(scale.String(), ".eE") {
		return pcjAmount{}, false
	}
	exponent, err := strconv.ParseInt(scale.String(), 10, 64)
	if err != nil || exponent < 0 || exponent > 255 {
		return pcjAmount{}, false
	}
	numerator, _ := new(big.Int).SetString(value, 10)
	denominator := new(big.Int).Exp(big.NewInt(10), big.NewInt(exponent), nil)
	return pcjAmount{code: code, value: new(big.Rat).SetFrac(numerator, denominator)}, true
}

// pcjAt is paymentchainjoin._at: an RFC 3339 UTC date-time that CPython's
// datetime.fromisoformat reads, which refuses year 0, hour 24 and second 60
// and keeps a fraction to the microsecond, truncated.
func pcjAt(stamp any) (time.Time, bool) {
	text, ok := stamp.(string)
	if !ok {
		return time.Time{}, false
	}
	parts := pcjStamp.FindStringSubmatch(text)
	if parts == nil {
		return time.Time{}, false
	}
	field := make([]int, 6)
	for i := range field {
		field[i], _ = strconv.Atoi(parts[i+1])
	}
	year, month, day, hour, minute, second := field[0], field[1], field[2], field[3], field[4], field[5]
	if year < 1 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	if day > time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day() {
		return time.Time{}, false
	}
	micros := 0
	if fraction := strings.TrimPrefix(parts[7], "."); fraction != "" {
		fraction = (fraction + "000000")[:6]
		micros, _ = strconv.Atoi(fraction)
	}
	return time.Date(year, time.Month(month), day, hour, minute, second, micros*1000, time.UTC), true
}

func pcjObject(value any, keys ...string) (map[string]any, bool) {
	object, ok := value.(map[string]any)
	for _, key := range keys {
		if !ok {
			return nil, false
		}
		object, ok = object[key].(map[string]any)
	}
	return object, ok
}

// pcjValid is paymentchainjoin._is_valid: whether one record holds on its own
// terms, as its own draft's checker reads it.
func pcjValid(kind string, value any) bool {
	record, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for _, key := range pcjRequired[kind] {
		if text, isText := record[key].(string); !isText || text == "" {
			return false
		}
	}
	switch kind {
	case "approval":
		_, amount := pcjReadAmount(record["limit"])
		_, at := pcjAt(record["approvedAt"])
		return amount && at
	case "execution":
		_, amount := pcjReadAmount(record["amount"])
		_, at := pcjAt(record["executedAt"])
		return amount && at
	case "settlement":
		return pcjSettlementValid(record)
	}
	return pcjOutcomeValid(record)
}

func pcjSettlementValid(record map[string]any) bool {
	terms, okTerms := pcjObject(record, "terms")
	payer, okPayer := pcjObject(record, "payerObserved")
	payee, okPayee := pcjObject(record, "payeeObserved")
	if !okTerms || !okPayer || !okPayee {
		return false
	}
	if _, ok := pcjReadAmount(terms["amount"]); !ok {
		return false
	}
	sent, okSent := pcjReadAmount(payer["amount"])
	received, okReceived := pcjReadAmount(payee["received"])
	fee, okFee := pcjReadAmount(payee["receiveFee"])
	_, okPayerAt := pcjAt(payer["observedAt"])
	_, okPayeeAt := pcjAt(payee["observedAt"])
	if !okSent || !okReceived || !okFee || !okPayerAt || !okPayeeAt {
		return false
	}
	payerStatus, okPayerStatus := payer["status"].(string)
	payeeStatus, okPayeeStatus := payee["status"].(string)
	total := new(big.Rat).Add(received.value, fee.value)
	return okPayerStatus && okPayeeStatus && payerStatus == "settled" && payeeStatus == "settled" &&
		fee.code == received.code && received.code == sent.code && sent.value.Cmp(total) == 0
}

func pcjOutcomeValid(record map[string]any) bool {
	if _, ok := pcjAt(record["assertedAt"]); !ok {
		return false
	}
	kind, ok := record["outcome"].(string)
	if !ok || !slices.Contains(pcjOutcomes, kind) {
		return false
	}
	raw, present := record["amount"]
	if kind == "refused" && !present {
		return true
	}
	amount, ok := pcjReadAmount(raw)
	if !ok {
		return false
	}
	if kind == "refused" {
		return amount.value.Sign() == 0
	}
	return amount.value.Sign() > 0
}

// pcjInvalid is paymentchainjoin._invalid.
func pcjInvalid(record map[string]any) bool {
	for _, kind := range pcjKinds[:3] {
		if _, ok := record[kind]; !ok {
			return true
		}
	}
	claim, _ := record["claim"].(map[string]any)
	if state, ok := claim["state"].(string); !ok || !slices.Contains(pcjClaims, state) {
		return true
	}
	for _, kind := range pcjKinds {
		if value, ok := record[kind]; ok && !pcjValid(kind, value) {
			return true
		}
	}
	return false
}

// pcjChain is a chain that passed record_invalid, read once: every record an
// object and every amount and time it states readable.
type pcjChain struct {
	approval, execution, settlement, outcome map[string]any
	limit, paid, terms, sent                 pcjAmount
	stated                                   *pcjAmount
	approved, executed, payerAt, payeeAt     time.Time
	asserted                                 *time.Time
	claimed                                  string
}

func pcjRead(record map[string]any) pcjChain {
	c := pcjChain{}
	c.approval, _ = record["approval"].(map[string]any)
	c.execution, _ = record["execution"].(map[string]any)
	c.settlement, _ = record["settlement"].(map[string]any)
	c.outcome, _ = record["outcome"].(map[string]any)
	payer, _ := pcjObject(c.settlement, "payerObserved")
	payee, _ := pcjObject(c.settlement, "payeeObserved")
	terms, _ := pcjObject(c.settlement, "terms")
	c.limit, _ = pcjReadAmount(c.approval["limit"])
	c.paid, _ = pcjReadAmount(c.execution["amount"])
	c.terms, _ = pcjReadAmount(terms["amount"])
	c.sent, _ = pcjReadAmount(payer["amount"])
	c.approved, _ = pcjAt(c.approval["approvedAt"])
	c.executed, _ = pcjAt(c.execution["executedAt"])
	c.payerAt, _ = pcjAt(payer["observedAt"])
	c.payeeAt, _ = pcjAt(payee["observedAt"])
	if c.outcome != nil {
		if raw, ok := c.outcome["amount"]; ok {
			stated, _ := pcjReadAmount(raw)
			c.stated = &stated
		}
		asserted, _ := pcjAt(c.outcome["assertedAt"])
		c.asserted = &asserted
	}
	claim, _ := record["claim"].(map[string]any)
	c.claimed, _ = claim["state"].(string)
	return c
}

// pcjLinksDiffer is link_digest_mismatch: each citation against the digest of
// the record it names.
func pcjLinksDiffer(c pcjChain) bool {
	approval, execution := pcjDigest(c.approval), pcjDigest(c.execution)
	links := [][2]any{{c.execution["approvalDigest"], approval}, {c.settlement["executionDigest"], execution}}
	if c.outcome != nil {
		links = append(links, [2]any{c.outcome["approvalDigest"], approval},
			[2]any{c.outcome["receiptDigest"], execution})
	}
	for _, link := range links {
		if cited, _ := link[0].(string); cited != link[1] {
			return true
		}
	}
	return false
}

func pcjSubjectsDiffer(c pcjChain) bool {
	subject := c.approval["subject"]
	for _, record := range []map[string]any{c.execution, c.settlement, c.outcome} {
		if record != nil && record["subject"] != subject {
			return true
		}
	}
	return c.approval["payee"] != c.execution["payee"]
}

func pcjCurrencyDiffers(c pcjChain) bool {
	amounts := []pcjAmount{c.paid, c.terms, c.sent}
	if c.stated != nil {
		amounts = append(amounts, *c.stated)
	}
	for _, amount := range amounts {
		if amount.code != c.limit.code {
			return true
		}
	}
	return false
}

func pcjOutcomeDiffers(c pcjChain) bool {
	if c.outcome == nil || c.outcome["outcome"] == "refused" {
		return false
	}
	order := c.stated.value.Cmp(c.sent.value)
	return order > 0 || (c.outcome["outcome"] == "settled" && order != 0)
}

func pcjDecide(value any) scDecision {
	record, ok := value.(map[string]any)
	if !ok {
		return scDecision{"deny", "contract_id_missing"}
	}
	contract, present := record["contractId"]
	if !present {
		return scDecision{"deny", "contract_id_missing"}
	}
	if text, isText := contract.(string); !isText || text != pcjContractID {
		return scDecision{"deny", "contract_id_unknown"}
	}
	if pcjInvalid(record) {
		return scDecision{"deny", "record_invalid"}
	}
	c := pcjRead(record)
	observed, earliest := c.payerAt, c.payeeAt
	if observed.Before(earliest) {
		observed, earliest = earliest, observed
	}
	checks := []struct {
		reason string
		fails  func() bool
	}{
		{"link_digest_mismatch", func() bool { return pcjLinksDiffer(c) }},
		{"subject_mismatch", func() bool { return pcjSubjectsDiffer(c) }},
		{"currency_mismatch", func() bool { return pcjCurrencyDiffers(c) }},
		{"execution_exceeds_approval", func() bool { return c.paid.value.Cmp(c.limit.value) > 0 }},
		{"settlement_amount_differs", func() bool { return !c.terms.equal(c.paid) || !c.sent.equal(c.paid) }},
		{"outcome_amount_differs", func() bool { return pcjOutcomeDiffers(c) }},
		{"execution_before_approval", func() bool { return c.executed.Before(c.approved) }},
		{"settlement_before_execution", func() bool { return earliest.Before(c.executed) }},
		{"outcome_before_settlement", func() bool { return c.asserted != nil && c.asserted.Before(observed) }},
		{"outcome_not_proven", func() bool { return c.claimed == "settled" && c.outcome == nil }},
	}
	for _, check := range checks {
		if check.fails() {
			return scDecision{"deny", check.reason}
		}
	}
	return scDecision{"allow", "chain_consistent"}
}

// pcjDigest is paymentchainjoin.digest: "sha256:" and the hex SHA-256 of the
// record as CPython's json.dumps(sort_keys=True, separators=(",", ":"),
// ensure_ascii=True) writes it. The record was read by decodeStrictJSON, so a
// float is a token the double profile reads and is written as CPython's
// repr() of that double.
func pcjDigest(record map[string]any) string {
	var buf bytes.Buffer
	if err := pcjDump(&buf, record); err != nil {
		return ""
	}
	sum := sha256.Sum256(buf.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:])
}

func pcjDump(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		buf.WriteString(strconv.FormatBool(v))
	case string:
		writePythonString(buf, v, true)
	case json.Number:
		token := v.String()
		if !strings.ContainsAny(token, ".eE") {
			n, ok := new(big.Int).SetString(token, 10)
			if !ok {
				return fmt.Errorf("corpora: %s is not a JSON integer", token)
			}
			buf.WriteString(n.String())
			return nil
		}
		double, finite := doubleOfToken(token)
		if !finite {
			return errors.New("corpora: a float the double profile does not read")
		}
		buf.WriteString(pcjFloatRepr(double))
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := pcjDump(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writePythonString(buf, k, true)
			buf.WriteByte(':')
			if err := pcjDump(buf, v[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("corpora: %T has no CPython json.dumps spelling here", value)
	}
	return nil
}

// pcjFloatRepr is CPython's repr() of a finite double: the shortest digits
// that read back as the same double, in positional form with at least one
// digit after the point when the decimal exponent is from -4 to 15, and as
// d.ddde+XX with a signed exponent of at least two digits otherwise.
func pcjFloatRepr(f float64) string {
	scientific := strconv.FormatFloat(f, 'e', -1, 64)
	sign := ""
	if strings.HasPrefix(scientific, "-") {
		sign, scientific = "-", scientific[1:]
	}
	mantissa, power, _ := strings.Cut(scientific, "e")
	exponent, _ := strconv.Atoi(power)
	digits := strings.Replace(mantissa, ".", "", 1)
	if exponent < -4 || exponent >= 16 {
		head := digits[:1]
		if len(digits) > 1 {
			head += "." + digits[1:]
		}
		return fmt.Sprintf("%s%se%+03d", sign, head, exponent)
	}
	if exponent < 0 {
		return sign + "0." + strings.Repeat("0", -exponent-1) + digits
	}
	if len(digits) <= exponent+1 {
		return sign + digits + strings.Repeat("0", exponent+1-len(digits)) + ".0"
	}
	return sign + digits[:exponent+1] + "." + digits[exponent+1:]
}
