package corpusreaders

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// defdValue decodes a JSON literal the way the reader decodes a case file.
func defdValue(t *testing.T, text string) any {
	t.Helper()
	value, err := decodeJSONNumbers([]byte(text))
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return value
}

// defdDigestOf is the digest the reader derives for one object literal.
func defdDigestOf(t *testing.T, text string) string {
	t.Helper()
	obj, ok := defdValue(t, text).(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object", text)
	}
	digest, err := defdDigest(obj)
	if err != nil || digest == "" {
		t.Fatalf("%s: digest %q %v", text, digest, err)
	}
	return digest
}

func TestDefinitionDigestSuiteName(t *testing.T) {
	if got := (definitionDigest{}).Suite(); got != "definition-digest/v1" {
		t.Errorf("suite %q", got)
	}
}

func TestDefinitionDigestVerdict(t *testing.T) {
	cases := []struct {
		approved, served string
		want             scDecision
	}{
		{"", "sha256:a", scDecision{"not_established", "digest_unavailable"}},
		{"sha256:a", "", scDecision{"not_established", "digest_unavailable"}},
		{"", "", scDecision{"not_established", "digest_unavailable"}},
		{"sha256:a", "sha256:a", scDecision{"match", "digests_equal"}},
		{"sha256:a", "sha256:b", scDecision{"changed", "digests_differ"}},
	}
	for _, c := range cases {
		if got := defdVerdict(c.approved, c.served); got != c.want {
			t.Errorf("%q vs %q: got %v, want %v", c.approved, c.served, got, c.want)
		}
	}
}

func TestDefinitionDigestKeepsMetaAndUnknownMembers(t *testing.T) {
	base := defdDigestOf(t, `{"name":"t","inputSchema":{"type":"object"}}`)
	withMeta := defdDigestOf(t, `{"name":"t","inputSchema":{"type":"object"},"_meta":{"x":1}}`)
	withUnknown := defdDigestOf(t, `{"name":"t","inputSchema":{"type":"object"},"future":[1,2.5,"a",null,true]}`)
	if base == withMeta || base == withUnknown || withMeta == withUnknown {
		t.Error("_meta and members the client does not know belong in the preimage")
	}
	reordered := defdDigestOf(t, `{"inputSchema":{"type":"object"},"name":"t"}`)
	if reordered != base {
		t.Error("member order in the source must not change the digest")
	}
}

func TestDefinitionDigestWriteOutsideTheDomain(t *testing.T) {
	for _, text := range []string{
		`{"a":9007199254740992}`,
		`{"a":[1,{"b":1e999}]}`,
		`{"a":[1,2,9007199254740993]}`,
	} {
		obj := defdValue(t, text).(map[string]any)
		digest, err := defdDigest(obj)
		if err != nil || digest != "" {
			t.Errorf("%s: want no digest and no error, got %q %v", text, digest, err)
		}
	}
	// A number that does not parse is an error, whether nested in an array or an object.
	for _, obj := range []map[string]any{
		{"a": json.Number("zz")},
		{"a": []any{json.Number("zz")}},
		{"a": map[string]any{"b": json.Number("zz")}},
		{"a": []any{struct{}{}}},
	} {
		if _, err := defdDigest(obj); err == nil {
			t.Errorf("%v: want an error", obj)
		}
	}
}

func TestDefinitionDigestDecide(t *testing.T) {
	object := `{"name":"t","description":"d"}`
	other := `{"name":"t","description":"e"}`
	digest := defdDigestOf(t, object)
	cases := []struct {
		name string
		text string
		want scDecision
	}{
		{"digest", `{"kind":"digest","object":` + object + `}`, scDecision{"digest", digest}},
		{"digest outside the domain", `{"kind":"digest","object":{"n":1e999}}`, scDecision{"no_digest", "number_outside_domain"}},
		{"pair match", `{"kind":"pair","approved":` + object + `,"served":` + object + `}`, scDecision{"match", "digests_equal"}},
		{"pair changed", `{"kind":"pair","approved":` + object + `,"served":` + other + `}`, scDecision{"changed", "digests_differ"}},
		{"contested", `{"kind":"contested","approved":` + object + `,"served":` + other + `}`, scDecision{"changed", "digests_differ"}},
		{"pair, one side outside the domain", `{"kind":"pair","approved":{"n":1e999},"served":` + object + `}`, scDecision{"not_established", "digest_unavailable"}},
		{"pair, both sides outside the domain", `{"kind":"pair","approved":{"n":1e999},"served":{"n":1e999}}`, scDecision{"not_established", "digest_unavailable"}},
	}
	for _, c := range cases {
		got, err := defdDecide(defdValue(t, c.text))
		if err != nil || got != c.want {
			t.Errorf("%s: got %v %v, want %v", c.name, got, err, c.want)
		}
	}
}

func TestDefinitionDigestDecideRefusals(t *testing.T) {
	object := `{"name":"t"}`
	cases := []struct {
		name string
		text string
		want string
	}{
		{"top level is a list", `[]`, "case.json is not an object"},
		{"no kind", `{}`, `case kind "" is not one this reader judges`},
		{"unknown kind", `{"kind":"other"}`, `case kind "other" is not one this reader judges`},
		{"digest without an object", `{"kind":"digest"}`, "object is not an object"},
		{"pair without approved", `{"kind":"pair","served":` + object + `}`, "approved is not an object"},
		{"pair without served", `{"kind":"pair","approved":` + object + `}`, "served is not an object"},
		{"listing without a pin", `{"kind":"listing","pages":[]}`, "pin is not an object"},
		{"listing without pages", `{"kind":"listing","pin":{}}`, "pages is not a list"},
		{"listing last page is not an object", `{"kind":"listing","pin":{},"pages":[1]}`, "the last page is not an object"},
		{"listing earlier page is not an object", `{"kind":"listing","pin":{},"pages":[1,{}]}`, "a page is not an object"},
		{"listing tool is not an object", `{"kind":"listing","pin":{},"pages":[{"tools":[1]}]}`, "a listed tool is not an object"},
	}
	for _, c := range cases {
		got, err := defdDecide(defdValue(t, c.text))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v %v, want an error naming %q", c.name, got, err, c.want)
		}
	}
	// A value that is not a decoded document reaches the writer's refusal.
	if _, err := defdDecide(map[string]any{"kind": "digest", "object": map[string]any{"a": 1}}); err == nil {
		t.Error("an unsupported value must be an error")
	}
	if _, err := defdDecide(map[string]any{"kind": "pair", "approved": map[string]any{"a": 1}, "served": map[string]any{}}); err == nil {
		t.Error("an unsupported value on the approved side must be an error")
	}
	if _, err := defdDecide(map[string]any{"kind": "pair", "approved": map[string]any{}, "served": map[string]any{"a": 1}}); err == nil {
		t.Error("an unsupported value on the served side must be an error")
	}
}

func TestDefinitionDigestListing(t *testing.T) {
	tool := `{"name":"t","description":"d"}`
	digest := defdDigestOf(t, tool)
	pin := func(name, d string) string {
		return `"pin":{"name":"` + name + `","digest":"` + d + `"}`
	}
	cases := []struct {
		name string
		text string
		want scDecision
	}{
		{"no pages", `{"kind":"listing",` + pin("t", digest) + `,"pages":[]}`, scDecision{"not_established", "listing_incomplete"}},
		{"cursor on the last page", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[` + tool + `],"nextCursor":"c"}]}`, scDecision{"not_established", "listing_incomplete"}},
		{"null cursor ends the listing", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[` + tool + `],"nextCursor":null}]}`, scDecision{"match", "digests_equal"}},
		{"empty cursor ends the listing", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[` + tool + `],"nextCursor":""}]}`, scDecision{"match", "digests_equal"}},
		{"name absent", `{"kind":"listing",` + pin("missing", digest) + `,"pages":[{"tools":[` + tool + `]}]}`, scDecision{"absent", "name_absent"}},
		{"page without tools", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{}]}`, scDecision{"absent", "name_absent"}},
		{"unnamed tool is skipped", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[{"description":"x"}]}]}`, scDecision{"absent", "name_absent"}},
		{"changed definition", `{"kind":"listing",` + pin("t", "sha256:0") + `,"pages":[{"tools":[` + tool + `]}]}`, scDecision{"changed", "digests_differ"}},
		{"pin without a digest", `{"kind":"listing","pin":{"name":"t"},"pages":[{"tools":[` + tool + `]}]}`, scDecision{"not_established", "digest_unavailable"}},
		{"served outside the domain", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[{"name":"t","n":1e999}]}]}`, scDecision{"not_established", "digest_unavailable"}},
		{"match across two pages", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[{"name":"u"}],"nextCursor":"c"},{"tools":[` + tool + `]}]}`, scDecision{"match", "digests_equal"}},
		{"duplicated name", `{"kind":"listing",` + pin("t", digest) + `,"pages":[{"tools":[` + tool + `,` + tool + `]}]}`, scDecision{"not_established", "name_duplicated"}},
	}
	for _, c := range cases {
		got, err := defdDecide(defdValue(t, c.text))
		if err != nil || got != c.want {
			t.Errorf("%s: got %v %v, want %v", c.name, got, err, c.want)
		}
	}
	// A definition that cannot be written is an error, not a decision.
	value := defdValue(t, `{"kind":"listing","pin":{"name":"t"},"pages":[{"tools":[{"name":"t"}]}]}`)
	named := value.(map[string]any)["pages"].([]any)[0].(map[string]any)["tools"].([]any)[0].(map[string]any)
	named["bad"] = 1
	if _, err := defdDecide(value); err == nil {
		t.Error("an unsupported value in a listed tool must be an error")
	}
}

// defdCorpus writes one case into a corpus directory and returns the directory
// and a manifest row that declares the case's files by digest.
func defdCorpus(t *testing.T, caseJSON string, expected scDecision) (string, map[string]any) {
	t.Helper()
	dir := t.TempDir()
	caseDir := filepath.Join(dir, "c1")
	if err := os.MkdirAll(caseDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caseDir, "case.json"), []byte(caseJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, map[string]any{
		"id":       "c1",
		"path":     "c1",
		"files":    map[string]string{"case.json": sha([]byte(caseJSON))},
		"expected": map[string]string{"decision": expected.Decision, "reason": expected.Reason},
	}
}

func defdManifest(t *testing.T, rows ...any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"corpusDigest": "sha256:none", "vectors": rows})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDefinitionDigestJudgeAgreesWithItsManifest(t *testing.T) {
	caseJSON := `{"kind":"pair","approved":{"name":"t"},"served":{"name":"t"}}`
	dir, row := defdCorpus(t, caseJSON, scDecision{"match", "digests_equal"})
	result, err := (definitionDigest{}).Judge(dir, defdManifest(t, row))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Members) != 1 || result.Members[0].ID != "c1" || result.Members[0].Kind != "match" {
		t.Fatalf("members %+v", result.Members)
	}
	if len(result.Members[0].Findings) != 0 {
		t.Errorf("member findings %v", result.Members[0].Findings)
	}
	// The manifest here declares a corpus digest no member produces, so the corpus is named.
	if len(result.Findings) == 0 {
		t.Error("a wrong corpus digest must be a finding")
	}
}

func TestDefinitionDigestJudgeNamesEachFault(t *testing.T) {
	caseJSON := `{"kind":"pair","approved":{"name":"a"},"served":{"name":"b"}}`
	dir, row := defdCorpus(t, caseJSON, scDecision{"match", "digests_equal"})
	result, err := (definitionDigest{}).Judge(dir, defdManifest(t, row))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(result.Members[0].Findings, "\n")
	if !strings.Contains(joined, "derived changed/digests_differ, the manifest declares match/digests_equal") {
		t.Errorf("findings %q", joined)
	}

	// A declared file whose bytes changed and one that is absent.
	dir, row = defdCorpus(t, caseJSON, scDecision{"changed", "digests_differ"})
	row["files"] = map[string]string{"case.json": "0000", "gone.json": "0000"}
	result, err = (definitionDigest{}).Judge(dir, defdManifest(t, row))
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(result.Members[0].Findings, "\n")
	for _, want := range []string{"case.json does not match its manifest digest", "gone.json is declared and absent"} {
		if !strings.Contains(joined, want) {
			t.Errorf("findings %q lack %q", joined, want)
		}
	}

	// A case file that is missing, and one that does not parse, and one the reader does not judge.
	dir, row = defdCorpus(t, caseJSON, scDecision{"changed", "digests_differ"})
	if err := os.Remove(filepath.Join(dir, "c1", "case.json")); err != nil {
		t.Fatal(err)
	}
	result, _ = (definitionDigest{}).Judge(dir, defdManifest(t, row))
	if joined = strings.Join(result.Members[0].Findings, "\n"); !strings.Contains(joined, "case.json cannot be read") {
		t.Errorf("findings %q", joined)
	}
	for text, want := range map[string]string{
		`{not json`:        "case.json does not parse",
		`{"kind":"other"}`: `case kind "other" is not one this reader judges`,
	} {
		dir, row = defdCorpus(t, text, scDecision{"changed", "digests_differ"})
		result, _ = (definitionDigest{}).Judge(dir, defdManifest(t, row))
		if joined = strings.Join(result.Members[0].Findings, "\n"); !strings.Contains(joined, want) {
			t.Errorf("%s: findings %q lack %q", text, joined, want)
		}
	}
}

func TestDefinitionDigestJudgeRefusesABadManifest(t *testing.T) {
	if _, err := (definitionDigest{}).Judge(t.TempDir(), []byte("{")); err == nil ||
		!strings.Contains(err.Error(), "MANIFEST.json does not parse") {
		t.Errorf("got %v", err)
	}
	// A row that is not an object is a finding, not a crash, and no member.
	raw := []byte(`{"corpusDigest":"x","vectors":[1]}`)
	result, err := (definitionDigest{}).Judge(t.TempDir(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Members) != 0 || len(result.Findings) == 0 ||
		!strings.Contains(result.Findings[0], "a manifest row does not parse") {
		t.Errorf("result %+v", result)
	}
}
