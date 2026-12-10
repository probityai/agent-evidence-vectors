package corpusreaders

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ddDecideText(t *testing.T, body string) (scDecision, error) {
	t.Helper()
	value, err := decodeJSONNumbers([]byte(body))
	if err != nil {
		t.Fatalf("test input does not parse: %v", err)
	}
	return ddDecide(value)
}

// Every case kind the reader judges reaches its own decision.
func TestDefinitionDigestDecisions(t *testing.T) {
	cases := []struct {
		name string
		body string
		want scDecision
	}{
		{"number outside the domain", `{"kind":"digest","object":{"n":1e999}}`, scDecision{"no_digest", "number_outside_domain"}},
		{"pair equal", `{"kind":"pair","approved":{"a":1},"served":{"a":1}}`, scDecision{"match", "digests_equal"}},
		{"pair changed", `{"kind":"contested","approved":{"a":1},"served":{"a":2}}`, scDecision{"changed", "digests_differ"}},
		{"pair without a digest", `{"kind":"pair","approved":{"a":1e999},"served":{"a":1}}`, scDecision{"not_established", "digest_unavailable"}},
		{"listing with no page", `{"kind":"listing","pin":{"name":"t"},"pages":[]}`, scDecision{"not_established", "listing_incomplete"}},
		{"listing with a cursor", `{"kind":"listing","pin":{"name":"t"},"pages":[{"tools":[],"nextCursor":"x"}]}`, scDecision{"not_established", "listing_incomplete"}},
		{"listing name gone", `{"kind":"listing","pin":{"name":"t"},"pages":[{"tools":[{"name":"u"}],"nextCursor":null}]}`, scDecision{"absent", "name_absent"}},
		{"listing name twice", `{"kind":"listing","pin":{"name":"t"},"pages":[{"tools":[{"name":"t"}]},{"tools":[{"name":"t"}],"nextCursor":""}]}`, scDecision{"not_established", "name_duplicated"}},
		{"listing pin without a digest", `{"kind":"listing","pin":{"name":"t"},"pages":[{"tools":[{"name":"t"}]}]}`, scDecision{"not_established", "digest_unavailable"}},
	}
	for _, c := range cases {
		got, err := ddDecideText(t, c.body)
		if err != nil || got != c.want {
			t.Errorf("%s: got %v %v, want %v", c.name, got, err, c.want)
		}
	}
	served, err := ddDecideText(t, `{"kind":"digest","object":{"name":"t"}}`)
	if err != nil || served.Decision != "digest" || !strings.HasPrefix(served.Reason, "sha256:") || len(served.Reason) != len("sha256:")+64 {
		t.Fatalf("digest: %v %v", served, err)
	}
	pinned := `{"kind":"listing","pin":{"name":"t","digest":"` + served.Reason + `"},"pages":[{"tools":[{"name":"t"}]}]}`
	if got, err := ddDecideText(t, pinned); err != nil || got != (scDecision{"match", "digests_equal"}) {
		t.Errorf("pinned listing: %v %v", got, err)
	}
}

// Every shape the reader refuses is an error, never a decision.
func TestDefinitionDigestRefusesMalformedCases(t *testing.T) {
	for _, body := range []string{
		`[]`,
		`{"kind":"other"}`,
		`{"kind":"digest","object":3}`,
		`{"kind":"pair","approved":3,"served":{}}`,
		`{"kind":"pair","approved":{},"served":3}`,
		`{"kind":"listing","pin":3,"pages":[]}`,
		`{"kind":"listing","pin":{},"pages":3}`,
		`{"kind":"listing","pin":{},"pages":[3]}`,
		`{"kind":"listing","pin":{},"pages":[{"tools":[3]}]}`,
	} {
		if got, err := ddDecideText(t, body); err == nil {
			t.Errorf("%s: want an error, got %v", body, got)
		}
	}
	if _, err := ddDigest(map[string]any{"x": []any{1}}); err == nil {
		t.Error("an unsupported value inside a list is an error")
	}
	if _, err := ddDecide(map[string]any{"kind": "digest", "object": map[string]any{"x": 1}}); err == nil {
		t.Error("an unsupported value in a digest case is an error")
	}
	if _, err := ddDecide(map[string]any{"kind": "pair", "approved": map[string]any{"x": 1}, "served": map[string]any{}}); err == nil {
		t.Error("an unsupported value in an approved definition is an error")
	}
	if _, err := ddDecide(map[string]any{"kind": "pair", "approved": map[string]any{}, "served": map[string]any{"x": 1}}); err == nil {
		t.Error("an unsupported value in a served definition is an error")
	}
	if _, err := ddDecide(map[string]any{"kind": "listing", "pin": map[string]any{"name": "t"},
		"pages": []any{map[string]any{"tools": []any{map[string]any{"name": "t", "x": 1}}}}}); err == nil {
		t.Error("an unsupported value in a listed definition is an error")
	}
	if ok, err := ddWrite(&strings.Builder{}, []any{json.Number("1e999")}); ok || err != nil {
		t.Errorf("a number outside the domain inside a list: %v %v", ok, err)
	}
}

func TestDefinitionDigestJudgesAManifest(t *testing.T) {
	dir := t.TempDir()
	caseDir := filepath.Join(dir, "cases", "one")
	if err := os.MkdirAll(caseDir, 0o750); err != nil {
		t.Fatal(err)
	}
	body := `{"kind":"pair","approved":{"a":1},"served":{"a":1}}`
	if err := os.WriteFile(filepath.Join(caseDir, "case.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := `{"vectors":[` +
		`{"id":"ok","path":"cases/one","expected":{"decision":"match","reason":"digests_equal"}},` +
		`{"id":"wrong","path":"cases/one","expected":{"decision":"changed","reason":"digests_differ"}},` +
		`{"id":"gone","path":"cases/none","expected":{"decision":"match","reason":"digests_equal"}},` +
		`"not a row"]}`
	result, err := definitionDigest{}.Judge(dir, []byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Members) != 3 || len(result.Members[0].Findings) != 0 {
		t.Fatalf("members: %+v", result.Members)
	}
	if len(result.Members[1].Findings) != 1 || !strings.Contains(result.Members[1].Findings[0], "derived match/digests_equal") {
		t.Errorf("a wrong expectation is a finding: %v", result.Members[1].Findings)
	}
	if len(result.Members[2].Findings) != 1 || !strings.Contains(result.Members[2].Findings[0], "case.json cannot be read") {
		t.Errorf("a missing case is a finding: %v", result.Members[2].Findings)
	}
	if len(result.Findings) == 0 {
		t.Error("a row that does not parse is a finding")
	}
	if _, err := (definitionDigest{}).Judge(dir, []byte("{")); err == nil {
		t.Error("a manifest that does not parse is an error")
	}
	for name, text := range map[string]string{"bad": "{", "list": "[]"} {
		d := filepath.Join(dir, name)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "case.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if f := ddJudgeMember(d, scVector{}); len(f) != 1 {
			t.Errorf("%s: %v", name, f)
		}
	}
}
