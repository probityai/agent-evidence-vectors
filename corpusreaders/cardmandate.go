package corpusreaders

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func init() { register(cardMandate{}) }

// cardMandate judges corpora/vectors-card-mandate/. Each member is what a
// facilitator holds when it settles a card authorization under the x402
// auth-capture card binding with the optional payload.mandate: its /supported
// entry and pinned issuer keys, the requirements, the client payload, the
// references it can resolve, the instant of the authorize settle and, for some
// members, the capture. The reader applies the checks the Python reader
// (packaging/agent_evidence_vectors/cardmandate.py) applies, in the same order,
// and names the first one that fails:
//
//  0. the case reads, with every field a check needs in its type:
//     unreadable/record_malformed, never accept;
//  1. the mandate type is in extra.mandateTypes: card_mandate_unsupported;
//  2. a reference in evidence resolves: retry/card_mandate_unavailable;
//  3. the evidence verifies (Ed25519 over the RFC 8785 record, pinned key, a
//     record that yields limit, expiry and merchants): card_mandate_invalid;
//  4. base64url(SHA-256(JCS(record))) equals digest: card_mandate_digest_mismatch;
//  5. payTo at extra.psp is a mandated merchant: card_mandate_merchant_mismatch;
//  6. asset is the limit's currency and amount is at most the limit:
//     card_mandate_exceeded;
//  7. the authorize settle is strictly before the expiry: card_mandate_expired;
//  8. a capture is at most the authorized amount, whatever the mandate's
//     expiry: capture_exceeds_authorization.
//
// Instants are integer nanoseconds and amounts are arbitrary-precision
// integers, so the boundary members are judged exactly on both rails.
type cardMandate struct{}

func (cardMandate) Suite() string { return "card-mandate/v1" }

type cmVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Twin     string            `json:"twin"`
}

// errCMMalformed marks a case that lacks a field a check needs.
var errCMMalformed = errors.New("record_malformed")

var (
	cmDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	cmTime    = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})` +
		`(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$`)
)

func (cardMandate) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	accepted := map[string]bool{}
	var vectors []cmVector
	for _, entry := range manifest.Vectors {
		var v cmVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		accepted[v.ID] = accepted[v.ID] || v.Expected.Decision == "accept"
		vectors = append(vectors, v)
	}
	for _, v := range vectors {
		caseDir := filepath.Join(dir, v.Path)
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = acFileFindings(caseDir, v.Files)
		if got := cmDecideDir(caseDir); got != v.Expected {
			member.Findings = append(member.Findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
				got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
		}
		if v.Expected.Decision != "accept" && !accepted[v.Twin] {
			member.Findings = append(member.Findings, "a refused member must name an accepted twin")
		}
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

// cmDecideDir reads case.json and decides it. Bytes that are not strict UTF-8
// JSON with no repeated member and nothing after the value are unreadable.
func cmDecideDir(caseDir string) scDecision {
	raw, err := readIn(caseDir, "case.json")
	if err != nil || !utf8.Valid(raw) || refuseRepeatedMembers(raw) != nil {
		return scDecision{"unreadable", "record_malformed"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return scDecision{"unreadable", "record_malformed"}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return scDecision{"unreadable", "record_malformed"}
	}
	return cmDecide(value)
}

// cmCase holds the fields of one case the checks read, each typed once.
type cmCase struct {
	mandateTypes []string
	issuerKeys   map[string]string
	amount       *big.Int
	asset, payTo string
	psp          string
	authorizeAt  int64
	mandate      map[string]any // type, digest, evidence; nil when absent
	references   map[string]any
	capture      *big.Int // nil when there is no capture
}

// cmReader reads typed fields and keeps the first failure.
type cmReader struct{ err error }

func (r *cmReader) fail() { r.err = errCMMalformed }

func (r *cmReader) obj(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		r.fail()
	}
	return m
}

func (r *cmReader) text(v any) string {
	s, ok := v.(string)
	if !ok || s == "" {
		r.fail()
	}
	return s
}

func (r *cmReader) amount(v any) *big.Int {
	s, ok := v.(string)
	if !ok || !cmDecimal.MatchString(s) {
		r.fail()
		return new(big.Int)
	}
	n, _ := new(big.Int).SetString(s, 10)
	return n
}

func (r *cmReader) instant(v any) int64 {
	s, ok := v.(string)
	if !ok {
		r.fail()
		return 0
	}
	t, ok := cmParseTime(s)
	if !ok {
		r.fail()
	}
	return t
}

func (r *cmReader) texts(v any) []string {
	list, ok := v.([]any)
	if !ok {
		r.fail()
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			r.fail()
		}
		out = append(out, s)
	}
	return out
}

func cmReadCase(value any) (*cmCase, error) {
	r := &cmReader{}
	c := &cmCase{issuerKeys: map[string]string{}, references: map[string]any{}}
	root := r.obj(value)
	facilitator := r.obj(root["facilitator"])
	extra := r.obj(r.obj(facilitator["supported"])["extra"])
	if types, ok := extra["mandateTypes"]; ok {
		c.mandateTypes = r.texts(types)
	}
	keys, ok := facilitator["issuerKeys"].([]any)
	if !ok {
		r.fail()
	}
	for _, key := range keys {
		entry := r.obj(key)
		keyid := r.text(entry["keyid"])
		c.issuerKeys[keyid] = r.text(entry["publicKey"])
	}
	requirements := r.obj(root["requirements"])
	c.amount = r.amount(requirements["amount"])
	c.asset = r.text(requirements["asset"])
	c.payTo = r.text(requirements["payTo"])
	c.psp = r.text(r.obj(requirements["extra"])["psp"])
	c.authorizeAt = r.instant(root["authorizeAt"])
	payload := r.obj(root["payload"])
	if raw, ok := payload["mandate"]; ok {
		mandate := r.obj(raw)
		switch mandate["evidence"].(type) {
		case map[string]any, string:
		default:
			r.fail()
		}
		c.mandate = map[string]any{"type": r.text(mandate["type"]),
			"digest": r.text(mandate["digest"]), "evidence": mandate["evidence"]}
	}
	if raw, ok := root["references"]; ok {
		c.references = r.obj(raw)
	}
	if raw, ok := root["capture"]; ok {
		capture := r.obj(raw)
		c.capture = r.amount(capture["amount"])
		r.instant(capture["at"])
	}
	return c, r.err
}

func cmDecide(value any) scDecision {
	c, err := cmReadCase(value)
	if err != nil {
		return scDecision{"unreadable", "record_malformed"}
	}
	if failure := cmMandateFailure(c); failure == "card_mandate_unavailable" {
		return scDecision{"retry", failure}
	} else if failure != "" {
		return scDecision{"refuse", failure}
	}
	if c.capture != nil && c.capture.Cmp(c.amount) > 0 {
		return scDecision{"refuse", "capture_exceeds_authorization"}
	}
	return scDecision{"accept", "authorized"}
}

// cmTerms is what a verified mandate record yields.
type cmTerms struct {
	limit     *big.Int
	currency  string
	expiresAt int64
	merchants [][2]string
}

func cmMandateFailure(c *cmCase) string {
	if c.mandate == nil {
		return ""
	}
	if !slices.Contains(c.mandateTypes, c.mandate["type"].(string)) {
		return "card_mandate_unsupported"
	}
	evidence := c.mandate["evidence"]
	if ref, ok := evidence.(string); ok {
		evidence = nil
		if entry, ok := c.references[ref].(map[string]any); ok && entry["status"] == "resolved" {
			evidence = entry["evidence"]
		}
	}
	if evidence == nil {
		return "card_mandate_unavailable"
	}
	record, terms := cmVerifiedRecord(evidence, c.issuerKeys)
	switch {
	case record == nil:
		return "card_mandate_invalid"
	case cmRecordDigest(record) != c.mandate["digest"]:
		return "card_mandate_digest_mismatch"
	case !slices.Contains(terms.merchants, [2]string{c.psp, c.payTo}):
		return "card_mandate_merchant_mismatch"
	case terms.currency != c.asset || c.amount.Cmp(terms.limit) > 0:
		return "card_mandate_exceeded"
	case c.authorizeAt >= terms.expiresAt:
		return "card_mandate_expired"
	}
	return ""
}

// cmPlain holds for strings, lists and objects only: the record format carries
// no number a canonicalizer could write two ways.
func cmPlain(v any) bool {
	switch x := v.(type) {
	case string:
		return true
	case []any:
		for _, item := range x {
			if !cmPlain(item) {
				return false
			}
		}
		return true
	case map[string]any:
		for _, item := range x {
			if !cmPlain(item) {
				return false
			}
		}
		return true
	}
	return false
}

// cmB64URL decodes unpadded base64url in its one canonical spelling.
func cmB64URL(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	out, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(out) != s {
		return nil, false
	}
	return out, true
}

func cmCanonical(record map[string]any) ([]byte, bool) {
	var buf strings.Builder
	if err := a2aWrite(&buf, record); err != nil {
		return nil, false
	}
	return []byte(buf.String()), true
}

func cmRecordDigest(record map[string]any) string {
	canonical, _ := cmCanonical(record)
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func cmVerifiedRecord(evidence any, keys map[string]string) (map[string]any, cmTerms) {
	e, ok := evidence.(map[string]any)
	if !ok {
		return nil, cmTerms{}
	}
	record, ok := e["record"].(map[string]any)
	keyid, idOK := e["keyid"].(string)
	if !ok || !idOK || !cmPlain(record) {
		return nil, cmTerms{}
	}
	keyText, known := keys[keyid]
	public, pubOK := cmB64URL(keyText)
	sig, sigOK := cmB64URL(e["signature"])
	message, msgOK := cmCanonical(record)
	if !known || !pubOK || !sigOK || !msgOK || len(public) != ed25519.PublicKeySize {
		return nil, cmTerms{}
	}
	sum := sha256.Sum256(public)
	if hex.EncodeToString(sum[:]) != keyid || !ed25519.Verify(public, message, sig) {
		return nil, cmTerms{}
	}
	terms, err := cmReadTerms(record)
	if err != nil {
		return nil, cmTerms{}
	}
	return record, terms
}

func cmReadTerms(record map[string]any) (cmTerms, error) {
	r := &cmReader{}
	limit := r.obj(record["limit"])
	merchants, ok := record["merchants"].([]any)
	if !ok || len(merchants) == 0 {
		r.fail()
	}
	terms := cmTerms{}
	for _, m := range merchants {
		entry := r.obj(m)
		psp := r.text(entry["psp"])
		terms.merchants = append(terms.merchants, [2]string{psp, r.text(entry["payTo"])})
	}
	terms.limit = r.amount(limit["amount"])
	terms.currency = r.text(limit["currency"])
	terms.expiresAt = r.instant(record["expiresAt"])
	return terms, r.err
}

func cmFloorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

func cmDaysFromCivil(year, month, day int64) int64 {
	if month <= 2 {
		year--
	}
	era := cmFloorDiv(year, 400)
	yoe := year - era*400
	shift := int64(9)
	if month > 2 {
		shift = -3
	}
	doy := (153*(month+shift)+2)/5 + day - 1
	return era*146097 + yoe*365 + yoe/4 - yoe/100 + doy - 719468
}

func cmDaysIn(year, month int64) int64 {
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

// cmParseTime is nanoseconds since the epoch for an RFC 3339 date-time with a
// zone, written as the Python reader's parse_time reads it.
func cmParseTime(text string) (int64, bool) {
	m := cmTime.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	n := make([]int64, 7)
	for i := 1; i <= 6; i++ {
		n[i], _ = strconv.ParseInt(m[i], 10, 64)
	}
	year, month, day, hour, minute, second := n[1], n[2], n[3], n[4], n[5], n[6]
	if month < 1 || month > 12 || day < 1 || day > cmDaysIn(year, month) || hour > 23 || minute > 59 || second > 59 {
		return 0, false
	}
	fraction := m[7]
	if len(fraction) > 9 {
		fraction = fraction[:9]
	}
	nanos, _ := strconv.ParseInt((fraction + "000000000")[:9], 10, 64)
	seconds := cmDaysFromCivil(year, month, day)*86400 + hour*3600 + minute*60 + second
	if m[8] != "" {
		oh, _ := strconv.ParseInt(m[9], 10, 64)
		om, _ := strconv.ParseInt(m[10], 10, 64)
		if oh > 23 || om > 59 {
			return 0, false
		}
		offset := (oh*60 + om) * 60
		if m[8] == "+" {
			seconds -= offset
		} else {
			seconds += offset
		}
	}
	return seconds*1_000_000_000 + nanos, true
}
