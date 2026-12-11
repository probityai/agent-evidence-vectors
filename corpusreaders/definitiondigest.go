package corpusreaders

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

func init() { register(definitionDigest{}) }

// definitionDigest judges corpora/vectors-definition-digest/. Each member is
// one MCP tool, prompt or resource-template definition, a pair of them, or a
// pin resolved over a listing. The reader applies the corpus's recommended
// rule, as packaging/agent_evidence_vectors/definitiondigest.py does, in the
// same order:
//
//  1. a number that is not finite or has magnitude 2^53 or more gives no
//     digest (no_digest);
//  2. the digest is SHA-256 over the RFC 8785 form of the whole object, with
//     the top-level _meta member and every member the client's schema
//     revision does not know kept in the preimage (digest);
//  3. a pair is match, changed, or not_established when either side has no
//     digest; a pin compared against no digest is never a match;
//  4. a listing whose last page names a nextCursor is not_established, a name
//     that no definition carries is absent, a name two definitions carry is
//     not_established, and one definition is compared with the pinned digest.
//
// The serializer is written here and imports no JSON library for output.
type definitionDigest struct{}

func (definitionDigest) Suite() string { return "definition-digest/v1" }

const ddSafeBound = 9007199254740992.0 // 2^53

func (definitionDigest) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v scVector
		if err := json.Unmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = ddJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func ddJudgeMember(caseDir string, v scVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	body, err := readIn(caseDir, "case.json")
	if err != nil {
		return append(findings, fmt.Sprintf("case.json cannot be read: %v", err))
	}
	value, err := decodeJSONNumbers(body)
	if err != nil {
		return append(findings, fmt.Sprintf("case.json does not parse: %v", err))
	}
	got, err := ddDecide(value)
	if err != nil {
		return append(findings, err.Error())
	}
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

func ddObject(value any, name string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", name)
	}
	return object, nil
}

// ddDecide gives the decision the whole-object rule derives for one case.
func ddDecide(value any) (scDecision, error) {
	c, err := ddObject(value, "case.json")
	if err != nil {
		return scDecision{}, err
	}
	kind, _ := c["kind"].(string)
	switch kind {
	case "digest":
		obj, err := ddObject(c["object"], "object")
		if err != nil {
			return scDecision{}, err
		}
		digest, err := ddDigest(obj)
		if err != nil {
			return scDecision{}, err
		}
		if digest == "" {
			return scDecision{"no_digest", "number_outside_domain"}, nil
		}
		return scDecision{"digest", digest}, nil
	case "pair", "contested":
		approved, err := ddObject(c["approved"], "approved")
		if err != nil {
			return scDecision{}, err
		}
		served, err := ddObject(c["served"], "served")
		if err != nil {
			return scDecision{}, err
		}
		a, err := ddDigest(approved)
		if err != nil {
			return scDecision{}, err
		}
		s, err := ddDigest(served)
		if err != nil {
			return scDecision{}, err
		}
		return ddVerdict(a, s), nil
	case "listing":
		return ddListing(c)
	}
	return scDecision{}, fmt.Errorf("case kind %q is not one this reader judges", kind)
}

// ddVerdict compares two digests; the empty string stands for no digest.
func ddVerdict(approved, served string) scDecision {
	switch {
	case approved == "" || served == "":
		return scDecision{"not_established", "digest_unavailable"}
	case approved == served:
		return scDecision{"match", "digests_equal"}
	}
	return scDecision{"changed", "digests_differ"}
}

func ddListing(c map[string]any) (scDecision, error) {
	pin, err := ddObject(c["pin"], "pin")
	if err != nil {
		return scDecision{}, err
	}
	pages, ok := c["pages"].([]any)
	if !ok {
		return scDecision{}, fmt.Errorf("pages is not a list")
	}
	if len(pages) == 0 {
		return scDecision{"not_established", "listing_incomplete"}, nil
	}
	last, err := ddObject(pages[len(pages)-1], "the last page")
	if err != nil {
		return scDecision{}, err
	}
	if cursor, present := last["nextCursor"]; present && cursor != nil && cursor != "" {
		return scDecision{"not_established", "listing_incomplete"}, nil
	}
	pinned, _ := pin["name"].(string)
	var named []map[string]any
	for _, p := range pages {
		page, err := ddObject(p, "a page")
		if err != nil {
			return scDecision{}, err
		}
		tools, _ := page["tools"].([]any)
		for _, t := range tools {
			tool, err := ddObject(t, "a listed tool")
			if err != nil {
				return scDecision{}, err
			}
			if name, isName := tool["name"].(string); isName && name == pinned {
				named = append(named, tool)
			}
		}
	}
	switch len(named) {
	case 0:
		return scDecision{"absent", "name_absent"}, nil
	case 1:
		served, err := ddDigest(named[0])
		if err != nil {
			return scDecision{}, err
		}
		approved, _ := pin["digest"].(string)
		return ddVerdict(approved, served), nil
	}
	return scDecision{"not_established", "name_duplicated"}, nil
}

// ddDigest is the SHA-256 of the RFC 8785 form of obj, or the empty string
// when a number in it is outside the domain.
func ddDigest(obj map[string]any) (string, error) {
	var b strings.Builder
	ok, err := ddWrite(&b, obj)
	if err != nil || !ok {
		return "", err
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ddWrite appends the canonical form of v. It reports false when v holds a
// number outside the domain.
func ddWrite(b *strings.Builder, v any) (bool, error) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case string:
		ddString(b, t)
	case json.Number:
		text, ok, err := ddNumber(t)
		if err != nil || !ok {
			return false, err
		}
		b.WriteString(text)
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if ok, err := ddWrite(b, item); err != nil || !ok {
				return false, err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return ddUTF16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			ddString(b, key)
			b.WriteByte(':')
			if ok, err := ddWrite(b, t[key]); err != nil || !ok {
				return false, err
			}
		}
		b.WriteByte('}')
	default:
		return false, fmt.Errorf("unsupported JSON value %T", v)
	}
	return true, nil
}

func ddUTF16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func ddString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// ddNumber is the ECMAScript Number::toString form RFC 8785 names. The bool
// is false when the number is outside the domain.
func ddNumber(n json.Number) (string, bool, error) {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil {
		if ne, isNum := err.(*strconv.NumError); isNum && ne.Err == strconv.ErrRange {
			return "", false, nil
		}
		return "", false, fmt.Errorf("number %q does not parse: %w", string(n), err)
	}
	if math.IsInf(f, 0) || math.IsNaN(f) || math.Abs(f) >= ddSafeBound {
		return "", false, nil
	}
	if f == 0 {
		return "0", true, nil
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	mantissa, exponent, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	shift, err := strconv.Atoi(exponent)
	if err != nil {
		return "", false, err
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	point := shift + 1
	k := len(digits)
	var body string
	switch {
	case k <= point && point <= 21:
		body = digits + strings.Repeat("0", point-k)
	case 0 < point && point <= 21:
		body = digits[:point] + "." + digits[point:]
	case -6 < point && point <= 0:
		body = "0." + strings.Repeat("0", -point) + digits
	default:
		e := point - 1
		lead := digits
		if k > 1 {
			lead = digits[:1] + "." + digits[1:]
		}
		signChar := "+"
		if e < 0 {
			signChar, e = "-", -e
		}
		body = lead + "e" + signChar + strconv.Itoa(e)
	}
	return sign + body, true, nil
}
