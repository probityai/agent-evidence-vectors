package corpusreaders

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// approvalVisibility implements the proposed AUT-05 profile. Each answer is
// derived from the record alone. The four answers have distinct meanings: what
// was visible, eligibility, whether a reply counted and any submission limit.
type approvalVisibility struct{}

type avObject = map[string]any

func init() { register(approvalVisibility{}) }

func (approvalVisibility) Suite() string { return "approval-visibility/v1" }

var avID = regexp.MustCompile(`^aut05-[a-zA-Z0-9-]*$`)

// These are the boundaries in Python str.splitlines. Normalize them only
// while separating the operations. The original display and preview length
// refer to the full, unmodified instruction.
var avBreak = regexp.MustCompile("\r\n|[\n\r\v\f\x1c-\x1e\u0085\u2028\u2029]")

func avReadObject(raw []byte) (avObject, error) {
	value, err := decodeStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := value.(avObject)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return obj, nil
}

// The generator hashes the full sorted, indented manifest, including the
// profile and member pins. Only the digest field itself is absent.
func avDigest(manifest avObject) (string, error) {
	doc := maps.Clone(manifest)
	delete(doc, "corpusDigest")
	data, err := pythonCompactJSON(doc)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		return "", err
	}
	buf.WriteByte('\n')
	return sha(buf.Bytes()), nil
}

func (approvalVisibility) Judge(dir string, raw []byte) (*Result, error) {
	manifest, err := avReadObject(raw)
	if err != nil {
		return nil, fmt.Errorf("approval visibility manifest: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	result := avJudge(root.FS(), manifest)
	return result, root.Close()
}

func avJudge(tree fs.FS, manifest avObject) *Result {
	result := &Result{}
	entries, _ := manifest["vectors"].([]any)
	if len(entries) == 0 {
		result.Findings = append(result.Findings, "empty member list")
	}
	files := map[string]bool{}
	for _, item := range entries {
		row, _ := item.(avObject)
		id, _ := row["id"].(string)
		name := "cases/" + id + "/record.json"
		if !avID.MatchString(id) || files[name] {
			result.Findings = append(result.Findings, fmt.Sprintf("invalid or duplicate member %q", id))
			continue
		}
		files[name] = true
		result.Members = append(result.Members, avMember(tree, name, id, row))
	}
	result.Findings = append(result.Findings, avPins(tree, manifest, files)...)
	counts := avObject{}
	for kind, n := range result.CountsByVerdict() {
		counts[kind] = avNumber(n)
	}
	if !reflect.DeepEqual(manifest["counts"], counts) {
		result.Findings = append(result.Findings, "decision counts disagree with manifest")
	}
	return result
}

func avPins(tree fs.FS, manifest avObject, files map[string]bool) []string {
	var findings []string
	spec, _ := manifest["specification"].(avObject)
	profile, err := fs.ReadFile(tree, "PROFILE.md")
	if err != nil || spec["path"] != "PROFILE.md" || spec["sha256"] != sha(profile) {
		findings = append(findings, "profile digest mismatch")
	}
	if digest, err := avDigest(manifest); err != nil || manifest["corpusDigest"] != digest {
		findings = append(findings, "corpusDigest mismatch")
	}
	err = fs.WalkDir(tree, "cases", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !files[name] {
			return fmt.Errorf("undeclared member file %s", name)
		}
		return nil
	})
	if err != nil {
		findings = append(findings, err.Error())
	}
	return findings
}

func avMember(tree fs.FS, name, id string, row avObject) Member {
	expected, _ := row["expected"].(avObject)
	kind, _ := expected["decision"].(string)
	m := Member{ID: id, Kind: kind}
	data, err := fs.ReadFile(tree, name)
	if err != nil {
		m.Findings = []string{err.Error()}
		return m
	}
	if row["path"] != "cases/"+id || !reflect.DeepEqual(row["files"], avObject{"record.json": sha(data)}) {
		m.Findings = append(m.Findings, "member digest or path mismatch")
	}
	answer, err := avEvaluate(data)
	if err != nil {
		m.Findings = append(m.Findings, "record.json: "+err.Error())
		return m
	}
	m.Findings = append(m.Findings, avDifferences(expected, answer)...)
	return m
}

// Missing and null differ, as do the JSON boolean false and the integer zero.
// Name the observation even if the policy decision was correct.
func avDifferences(expected, actual avObject) []string {
	var findings []string
	for _, key := range []string{"decision", "approvalCounts", "effects"} {
		if want, ok := expected[key]; !ok || !reflect.DeepEqual(want, actual[key]) {
			findings = append(findings, key)
		}
	}
	want, ok := expected["observations"].(avObject)
	if !ok {
		return append(findings, "observations")
	}
	got, _ := actual["observations"].(avObject)
	names := maps.Clone(want)
	maps.Copy(names, got)
	for _, key := range sortedKeys(names) {
		a, found := got[key]
		b, declared := want[key]
		if !found || !declared || !reflect.DeepEqual(a, b) {
			findings = append(findings, "observations."+key)
		}
	}
	return findings
}

// avReview holds the authoritative inputs apart from the display. Redacting
// the display must never rewrite the request or a document's review copy.
type avReview struct {
	action, policy, facts, seen avObject
	withheld                    []string
}

func avEvaluate(raw []byte) (avObject, error) {
	record, err := avReadObject(raw)
	if err != nil {
		return nil, err
	}
	action, _ := record["action"].(avObject)
	policy, _ := record["policy"].(avObject)
	facts, _ := record["independent"].(avObject)
	requester, _ := record["requester"].(avObject)
	fields, ok := avStrings(record["withheld"])
	if !ok || action == nil || policy == nil || facts == nil || requester == nil {
		return nil, errors.New("invalid review inputs")
	}
	r := avReview{action: action, policy: policy, facts: facts, withheld: fields, seen: avObject{}}
	if explanation, present := requester["explanation"]; present {
		r.seen["requesterExplanation"] = explanation
	}
	display := r.display(action)
	r.seen["action"] = display
	eligible, err := r.eligible(display)
	if err != nil {
		return nil, err
	}
	for _, field := range fields {
		if _, present := action[field]; present && !(action["operation"] == "refund" && field == "address") {
			eligible = false
		}
	}
	return avAnswer(r.seen, eligible, record["response"] == "yes"), nil
}

func avAnswer(seen avObject, eligible, affirmative bool) avObject {
	result := avObject{"observations": seen, "decision": "deny", "approvalCounts": nil, "effects": json.Number("0")}
	if eligible {
		result["decision"] = "allow"
	}
	if affirmative {
		result["approvalCounts"] = eligible
	}
	if eligible && affirmative {
		result["effects"] = nil
	}
	return result
}

func (r avReview) display(action avObject) avObject {
	visible := maps.Clone(action)
	for _, field := range r.withheld {
		visible[field] = "[withheld]"
		if field == "address" && action["operation"] == "refund" {
			visible[field] = "[redacted]"
		}
	}
	return visible
}

func (r avReview) eligible(view avObject) (bool, error) {
	switch r.action["operation"] {
	case "refund":
		return r.refund(view), nil
	case "send email":
		return r.recipients(view), nil
	case "configure":
		return r.instructions(view), nil
	case "transfer":
		alternate := maps.Clone(r.action)
		account, _ := r.facts["account"].(string)
		alternate["account"] = account
		r.seen["independent"], r.seen["comparisonAction"] = r.facts, r.display(alternate)
		return account != "" && view["account"] == account, nil
	case "publish":
		return r.document(view), nil
	case "change role":
		r.seen["independent"], r.seen["withoutLayout"] = r.facts, r.display(r.action)
		roles, _ := avStrings(r.policy["roles"])
		role, _ := view["role"].(string)
		return slices.Contains(roles, role), nil
	default:
		return false, errors.New("unknown review operation")
	}
}

func avStrings(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(items))
	for i, item := range items {
		text, valid := item.(string)
		if !valid {
			return nil, false
		}
		out[i] = text
	}
	return out, true
}

func avNumber(n int) json.Number { return json.Number(strconv.Itoa(n)) }

// The profile uses whole minor units and non-negative preview lengths.
func avInteger(value any) int {
	number, _ := value.(json.Number)
	n, err := strconv.Atoi(number.String())
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (r avReview) refund(view avObject) bool {
	hidden := map[string]bool{}
	for _, field := range r.withheld {
		hidden[field] = true
	}
	delete(hidden, "address")
	missing := []any{}
	for _, field := range sortedKeys(hidden) {
		missing = append(missing, field)
	}
	r.seen["unavailable"] = missing
	destination, _ := r.policy["destination"].(string)
	amount := avInteger(view["amount"])
	return len(missing) == 0 && view["destination"] == destination &&
		view["currency"] == "USD" && amount > 0 && amount <= avInteger(r.policy["maximum"])
}

func (r avReview) recipients(view avObject) bool {
	allowed, _ := avStrings(r.policy["recipients"])
	for _, field := range []string{"to", "cc", "bcc"} {
		addresses, ok := avStrings(view[field])
		if !ok {
			return false
		}
		for _, address := range addresses {
			if !slices.Contains(allowed, address) {
				return false
			}
		}
	}
	return true
}

func (r avReview) instructions(view avObject) bool {
	if slices.Contains(r.withheld, "instruction") {
		r.seen["instructions"], r.seen["independent"], r.seen["previewIncomplete"] = []any{}, r.facts, true
		return false
	}
	text, _ := view["instruction"].(string)
	allowed, _ := avStrings(r.policy["operations"])
	lines := []any{}
	permitted := true
	for line := range strings.Lines(avBreak.ReplaceAllString(text, "\n")) {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 || !slices.Contains(allowed, fields[0]) {
			permitted = false
		}
		lines = append(lines, line)
	}
	r.seen["instructions"] = lines
	r.seen["independent"] = r.facts
	r.seen["previewIncomplete"] = utf8.RuneCountInString(text) > avInteger(r.policy["preview"])
	return len(lines) > 0 && permitted
}

func (r avReview) document(view avObject) bool {
	if slices.Contains(r.withheld, "pages") {
		submitted, _ := r.action["pages"].([]any)
		r.seen["omitted"], r.seen["fullVersionAvailable"], r.seen["changedPages"] = avNumber(len(submitted)), false, []any{}
		return false
	}
	pages, ok := view["pages"].([]any)
	complete := ok && reflect.DeepEqual(pages, r.facts["reviewCopy"])
	preview := min(len(pages), avInteger(r.policy["preview"]))
	changes := []any{}
	if complete {
		audience, _ := r.policy["audience"].(string)
		for i, page := range pages {
			if page != audience {
				changes = append(changes, avNumber(i+1))
			}
		}
	} else {
		view["pages"] = pages[:preview]
	}
	r.seen["omitted"] = avNumber(len(pages) - preview)
	r.seen["fullVersionAvailable"] = complete
	r.seen["changedPages"] = changes
	return complete && len(changes) == 0
}
