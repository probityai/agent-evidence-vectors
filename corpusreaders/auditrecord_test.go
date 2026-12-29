package corpusreaders

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const arCorpusDir = "../corpora/vectors-agent-audit-record"

func arLoad(t *testing.T) (arManifest, map[string][]byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(arCorpusDir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest arManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{}
	for _, v := range manifest.Vectors {
		body, err := os.ReadFile(filepath.Join(arCorpusDir, v.File))
		if err != nil {
			t.Fatal(err)
		}
		if v.Expected.Dating != nil {
			// A retained member's file is the envelope beside its retention
			// entry; the record rules judge the envelope.
			if body, _, err = arUnwrapRetained(body); err != nil {
				t.Fatal(err)
			}
		}
		if v.Expected.Set != nil {
			// A set member's file is a bundle of envelopes; the record rules
			// judge its first, and TestAuditRecordSetRulesAreLoadBearing the set.
			envelopes, err := arSetRecords(body)
			switch {
			case err == nil && len(envelopes) > 0:
				body = envelopes[0]
			case len(v.Expected.Set.Codes) > 0 && v.Expected.Set.Codes[0] == "set-unreadable":
				// A set declared unreadable has no record to judge; the record
				// rules judge the bytes as they stand.
			default:
				t.Fatalf("%s: the set carries no readable record", v.DraftID)
			}
		}
		bodies[v.ID] = body
	}
	return manifest, bodies
}

// TestAuditRecordCorpusBehaves: every member reaches the verdict, the first
// refusal and the recomputed tier its manifest entry declares, on this rail.
func TestAuditRecordCorpusBehaves(t *testing.T) {
	result, err := Judge(arCorpusDir)
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK() {
		for _, m := range result.Members {
			for _, f := range m.Findings {
				t.Errorf("%s: %s", m.ID, f)
			}
		}
		for _, f := range result.Findings {
			t.Errorf("corpus: %s", f)
		}
	}
	// The judge must reach every member the manifest lists, once each; the
	// expected count is the manifest's own, never a number typed here.
	manifest, _ := arLoad(t)
	judged := map[string]int{}
	for _, m := range result.Members {
		judged[m.ID]++
	}
	for _, v := range manifest.Vectors {
		if judged[v.ID] != 1 {
			t.Errorf("%s: judged %d times, want once", v.ID, judged[v.ID])
		}
	}
	if len(result.Members) != len(manifest.Vectors) || len(judged) != len(manifest.Vectors) {
		t.Fatalf("manifest lists %d members, the judge read %d (%d distinct)",
			len(manifest.Vectors), len(result.Members), len(judged))
	}
}

// TestAuditRecordDatingRulesAreLoadBearing disables one dating rule at a time.
// Each must move some retained member off its declared dating result, and none
// may move a retained member's record verdict.
func TestAuditRecordDatingRulesAreLoadBearing(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(arCorpusDir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest arManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	heads := arHeads(&manifest)
	key := manifest.Keys.Observer.PublicKey
	retained := 0
	for _, name := range arDatingRuleNames() {
		if name == "entry-envelope-digest" { // no Appendix B row reaches it
			continue
		}
		moved := false
		for _, v := range manifest.Vectors {
			if v.Expected.Dating == nil {
				continue
			}
			retained++
			body, err := os.ReadFile(filepath.Join(arCorpusDir, v.File))
			if err != nil {
				t.Fatal(err)
			}
			report, dated := arVerifyRetained(body, manifest.typeFor(v), key, manifest.textFor(v), heads, name)
			want := "valid"
			if v.Expected.Verdict != nil {
				want = *v.Expected.Verdict
			}
			if report.verdict != want {
				t.Errorf("disabling %s moves %s's verdict to %s, declared %s", name, v.DraftID, report.verdict, want)
			}
			if !dated.equal(*v.Expected.Dating) {
				moved = true
			}
		}
		if !moved {
			t.Errorf("dating rule %s is inert: disabling it moves no retained member", name)
		}
	}
	if retained == 0 {
		t.Fatal("the corpus carries no retained member")
	}
}

// TestAuditRecordRulesAreLoadBearing disables one rule at a time. Each must
// change what some reject member is refused for, and none may refuse an
// accept member when it is switched off.
func TestAuditRecordRulesAreLoadBearing(t *testing.T) {
	manifest, bodies := arLoad(t)
	key := manifest.Keys.Observer.PublicKey
	full := map[string]arReport{}
	for _, v := range manifest.Vectors {
		full[v.ID] = arVerify(bodies[v.ID], manifest.typeFor(v), key, manifest.textFor(v), "")
	}
	names := []string{"signature"}
	for _, rule := range arRules(manifest.PredicateType) {
		if rule.name != "statement" { // no Appendix B row reaches it
			names = append(names, rule.name)
		}
	}
	for _, name := range names {
		moved := false
		for _, v := range manifest.Vectors {
			got := arVerify(bodies[v.ID], manifest.typeFor(v), key, manifest.textFor(v), name)
			if v.Kind == "accept" && got.verdict != "valid" {
				t.Errorf("disabling %s refuses accept member %s", name, v.DraftID)
			}
			if v.Kind == "reject" && (got.verdict != full[v.ID].verdict || got.code != full[v.ID].code) {
				moved = true
			}
		}
		if !moved {
			t.Errorf("rule %s is inert: disabling it changes no reject member", name)
		}
	}
}

// TestAuditRecordRefusesForeignShapes covers the refusals no corpus member
// reaches: an unreadable envelope, a foreign payload type, a wrong predicate
// type, a non-object statement and a mistyped member.
func TestAuditRecordRefusesForeignShapes(t *testing.T) {
	manifest, bodies := arLoad(t)
	key := manifest.Keys.Observer.PublicKey
	var accept []byte
	for _, v := range manifest.Vectors {
		if v.DraftID == "A1" {
			accept = bodies[v.ID]
		}
	}
	cases := map[string][]byte{
		"not json":          []byte("{"),
		"foreign type":      []byte(strings.Replace(string(accept), "application/vnd.in-toto+json", "text/plain", 1)),
		"bad base64":        []byte(`{"payload":"@@","payloadType":"application/vnd.in-toto+json","signatures":[]}`),
		"array statement":   []byte(`{"payload":"W10=","payloadType":"application/vnd.in-toto+json","signatures":[]}`),
		"float statement":   []byte(`{"payload":"eyJhIjoxLjV9","payloadType":"application/vnd.in-toto+json","signatures":[]}`),
		"integral fraction": []byte(`{"payload":"eyJhIjoxLjB9","payloadType":"application/vnd.in-toto+json","signatures":[]}`),
		"integral exponent": []byte(`{"payload":"eyJhIjoxZTJ9","payloadType":"application/vnd.in-toto+json","signatures":[]}`),
		"garbage statement": []byte(`{"payload":"e30x","payloadType":"application/vnd.in-toto+json","signatures":[]}`),
	}
	for name, body := range cases {
		if got := arVerify(body, manifest.PredicateType, key, arTextPublished, ""); got.verdict != "malformed" {
			t.Errorf("%s: expected malformed, got %s", name, got.verdict)
		}
	}
	if got := arVerify(accept, "urn:other", key, arTextPublished, ""); got.code != "predicate-type-mismatch" {
		t.Errorf("wrong predicate type: got %q", got.code)
	}
	if got := arVerify(accept, manifest.PredicateType, "zz", arTextPublished, ""); got.code != "signature-invalid" {
		t.Errorf("unreadable key: got %q", got.code)
	}
	if got := arVerify(accept, manifest.PredicateType, key, arTextPublished, "signature"); got.verdict != "valid" {
		t.Errorf("A1 with the signature rule off: got %s", got.verdict)
	}
}

func TestAuditRecordHelpers(t *testing.T) {
	if !arUnder("/srv/ledger/a", "/srv/ledger/") || arUnder("/srv/ledgers/a", "/srv/ledger") {
		t.Error("segment-boundary containment")
	}
	if !arUnder("/x", "/") || !arUnder("/srv/ledger", "/srv/ledger/") {
		t.Error("universal scope and the scope itself")
	}
	if _, err := arInstant("yesterday"); err == nil {
		t.Error("a non-RFC 3339 time must refuse")
	}
	for _, c := range []struct{ reported, observed, want string }{
		{"permit", "occurred", "agree"}, {"deny", "none", "agree"}, {"deny", "occurred", "disagree"},
		{"permit", "none", "not-exercised"}, {"deny", "unknown", "indeterminate"},
	} {
		if got := arDeriveAgreement(c.reported, c.observed); got != c.want {
			t.Errorf("%s beside %s: got %s, want %s", c.reported, c.observed, got, c.want)
		}
	}
	if arRun(func(*arState) error { panic("mistyped member") }, &arState{}) == nil {
		t.Error("a panicking rule must refuse rather than crash the replay")
	}
	if arHasAll(nil, []string{"a"}) {
		t.Error("a missing object carries no members")
	}
}

// TestAuditRecordIssuedAtRule: issuedAt must parse as an instant and must not
// be earlier than effect.interval.sealedAt, however far earlier (IS1, IS2).
func TestAuditRecordIssuedAtRule(t *testing.T) {
	for _, c := range []struct {
		issued any
		want   string
	}{
		{"2026-09-19T11:04:06Z", ""},
		{"2026-09-19T11:04:11Z", ""},
		{"2026-09-19T13:04:06+02:00", ""},
		{"2026-09-19T11:04:05Z", "issued-before-sealed"},
		{"2026-09-18T11:04:06Z", "issued-before-sealed"},
		{"2026-09-19T12:04:05+02:00", "issued-before-sealed"},
		{"yesterday", "timestamp-malformed"},
		{"2026-09-19", "timestamp-malformed"},
		{"2026-09-19T11:04:11", "timestamp-malformed"},
		{"", "timestamp-malformed"},
		{20260919, "timestamp-malformed"},
		{nil, "timestamp-malformed"},
	} {
		state := &arState{pred: map[string]any{
			"issuedAt": c.issued,
			"effect":   map[string]any{"interval": map[string]any{"sealedAt": "2026-09-19T11:04:06Z"}},
		}}
		err := arRuleIssuedAfterSealed(state)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, c.want) || (c.want == "" && got != "") {
			t.Errorf("issuedAt %v: got %q, want %q", c.issued, got, c.want)
		}
	}
	state := &arState{pred: map[string]any{
		"issuedAt": "2026-09-19T11:04:11Z",
		"effect":   map[string]any{"interval": map[string]any{"sealedAt": "later"}},
	}}
	if arRuleIssuedAfterSealed(state) == nil {
		t.Error("an unparsable sealedAt leaves the two times uncomparable and must refuse")
	}
}

// arFailingDraftIDs judges the corpus, every member under its own text, and
// returns the identifier of every member with a finding, in manifest order.
func arFailingDraftIDs(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(arCorpusDir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	result, err := arJudge(arCorpusDir, raw)
	if err != nil {
		t.Fatal(err)
	}
	var failing []string
	for _, m := range result.Members {
		if len(m.Findings) > 0 {
			label, _, _ := strings.Cut(m.Findings[0], ":")
			failing = append(failing, label)
		}
	}
	return failing
}

// TestAuditRecordClosedSetsAreForced: a reader that knows only the one value of
// each closed set Appendix B's accept rows carry (standing-source, check) fails
// this corpus, and fails it on exactly the members that carry the other values.
// Without them it scored every Appendix B row.
func TestAuditRecordClosedSetsAreForced(t *testing.T) {
	if got := arFailingDraftIDs(t); len(got) != 0 {
		t.Fatalf("the tracked corpus must judge clean first, failing: %v", got)
	}
	inputs := arUnavailableInputs
	arUnavailableInputs = []string{"standing-source"}
	got := strings.Join(arFailingDraftIDs(t), ",")
	arUnavailableInputs = inputs
	// A18 to A20 name policy-source, key-source and consumption-state. FR7
	// names key-source where its fresh entry derives none: still refused, but
	// at the vocabulary check rather than the pinned set mismatch.
	if got != "A12,A13,A14,A18,A19,A20,FR7" {
		t.Errorf("unavailableInput hard-coded to standing-source: failing %q, want A12,A13,A14,A18,A19,A20,FR7", got)
	}
	var acts *[]string
	for i := range arVocabularies {
		if arVocabularies[i].path == "oversight.act" {
			acts = &arVocabularies[i].allowed
		}
	}
	if acts == nil {
		t.Fatal("no oversight.act vocabulary")
	}
	saved := *acts
	*acts = []string{"check"}
	got = strings.Join(arFailingDraftIDs(t), ",")
	*acts = saved
	if got != "A15,A16,A17" {
		t.Errorf("oversight.act hard-coded to check: failing %q, want A15,A16,A17", got)
	}
}

// TestAuditRecordFreshness pins the Section 5.4 sentences one at a time: an age
// one second less than maxAge is fresh, an age equal to it is fresh under the
// published text and stale under the proposed text (atBound), an input
// never held is unavailable, a lastResult up to the skew tolerance after the
// reference time is fresh and one second past it is malformed, and maxAge is a
// non-negative integer.
func TestAuditRecordFreshness(t *testing.T) {
	reportedAt, err := arInstant("2026-09-19T11:04:02Z")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		last        string
		maxAge      int64
		unavailable bool
		atBound     bool
		code        string
	}{
		{"2026-09-19T10:04:03Z", 3600, false, false, ""},
		{"2026-09-19T10:04:02Z", 3600, true, true, ""},
		{"2026-09-19T11:04:02Z", 0, true, true, ""},
		{arNeverHeld, 3600, true, false, ""},
		{"2026-09-19T11:09:02Z", 0, false, false, ""},
		{"2026-09-19T11:09:03Z", 3600, false, false, "evaluation-result-after-decision"},
		{"2026-09-19T10:00:00Z", math.MaxInt64, false, false, ""},
		{"yesterday", 3600, false, false, "timestamp-malformed"},
	}
	for _, text := range []string{arTextProposed05, arTextPublished} {
		for _, c := range cases {
			want := c.unavailable
			if c.atBound && text == arTextPublished {
				want = false
			}
			got, err := arEntryUnavailable(map[string]any{"lastResult": c.last}, c.maxAge, reportedAt, text)
			code := ""
			if err != nil {
				code = err.Error()
			}
			if got != want || code != c.code {
				t.Errorf("%s: lastResult %s, maxAge %d: got (%v, %q), want (%v, %q)",
					text, c.last, c.maxAge, got, code, want, c.code)
			}
		}
	}
	for _, c := range []struct {
		value any
		ok    bool
	}{
		{json.Number("0"), true}, {json.Number("3600"), true}, {json.Number("-1"), false},
		{json.Number("1.5"), false}, {"3600", false}, {nil, false},
	} {
		if _, ok := arMaxAge(c.value); ok != c.ok {
			t.Errorf("maxAge %#v: accepted %v, want %v", c.value, ok, c.ok)
		}
	}
}

// TestAuditRecordMembersScoreUnderTheirOwnText: Judge scores every member,
// published and proposed, under the text it is labelled with, and the corpus
// judges clean; read under the published text alone, it is the proposed members
// that differ, never a published one.
func TestAuditRecordMembersScoreUnderTheirOwnText(t *testing.T) {
	manifest, _ := arLoad(t)
	proposed := map[string]bool{}
	for _, v := range manifest.Vectors {
		if v.proposed() {
			proposed[v.DraftID] = true
		}
	}
	if len(proposed) == 0 {
		t.Fatal("the corpus carries no proposed member, so this case proves nothing")
	}
	if got := arFailingDraftIDs(t); len(got) != 0 {
		t.Fatalf("a member fails under its own text: %v", got)
	}
	key := manifest.Keys.Observer.PublicKey
	for _, v := range manifest.Vectors {
		if v.Expected.Set != nil || v.Expected.Dating != nil || v.Kind == "indeterminate" {
			continue
		}
		body, err := readIn(arCorpusDir, v.File)
		if err != nil {
			t.Fatal(err)
		}
		got := arVerify(body, manifest.typeFor(v), key, arTextPublished, "")
		if v.Expected.Verdict != nil && got.verdict != *v.Expected.Verdict && !proposed[v.DraftID] {
			t.Errorf("%s is published and the published text gives %s", v.DraftID, got.verdict)
		}
	}
}

// TestAuditRecordReferenceTime pins the reference time of the proposed text:
// decision.reportedAt when no evaluatedAt is carried, decision.evaluatedAt when
// one is, an evaluatedAt equal to reportedAt accepted and any later one malformed,
// inside the skew tolerance or past it, and an evaluatedAt that is not a date-time
// malformed. Under the published text it is decision.reportedAt whatever the
// record carries.
func TestAuditRecordReferenceTime(t *testing.T) {
	const reportedAt = "2026-09-19T11:04:02Z"
	cases := []struct {
		evaluatedAt any
		want        string
		code        string
	}{
		{nil, reportedAt, ""},
		{"2026-09-19T10:34:02Z", "2026-09-19T10:34:02Z", ""},
		{reportedAt, reportedAt, ""},
		{"2026-09-19T11:04:03Z", "", "evaluation-result-after-decision"},
		{"2026-09-19T11:09:02Z", "", "evaluation-result-after-decision"},
		{"2026-09-19T11:09:03Z", "", "evaluation-result-after-decision"},
		{"yesterday", "", "timestamp-malformed"},
		{json.Number("1"), "", "timestamp-malformed"},
	}
	for _, c := range cases {
		decision := map[string]any{"reportedAt": reportedAt}
		if c.evaluatedAt != nil {
			decision["evaluatedAt"] = c.evaluatedAt
		}
		published, err := arReferenceTime(map[string]any{"decision": decision}, arTextPublished)
		if err != nil || published.Format(time.RFC3339) != reportedAt {
			t.Errorf("evaluatedAt %v under the published text: %v %v, want %s", c.evaluatedAt, published, err, reportedAt)
		}
		got, err := arReferenceTime(map[string]any{"decision": decision}, arTextProposed05)
		code := ""
		if err != nil {
			code = err.Error()
		}
		if code != c.code {
			t.Errorf("evaluatedAt %v: refusal %q, want %q", c.evaluatedAt, code, c.code)
			continue
		}
		if c.code == "" && got.Format(time.RFC3339) != c.want {
			t.Errorf("evaluatedAt %v: reference %s, want %s", c.evaluatedAt, got.Format(time.RFC3339), c.want)
		}
	}
}
