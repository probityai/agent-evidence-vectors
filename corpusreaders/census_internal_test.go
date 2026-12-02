package corpusreaders

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStrictCanonicalForms holds strictCanonical to the forms
// strictjson.canonical writes (tests/test_census_tools.py holds the Python
// side to the same rows).
func TestStrictCanonicalForms(t *testing.T) {
	for text, want := range map[string]string{
		`null`:               "n",
		`true`:               "t",
		`false`:              "f",
		`"ab"`:               "s:6162",
		`"\u00e9"`:           "s:c3a9",
		`-0`:                 "i:0",
		`9007199254740993`:   "i:9007199254740993",
		`1.0`:                "d:3ff0000000000000",
		`-0.0`:               "d:8000000000000000",
		`1e2`:                "d:4059000000000000",
		`[1,1.0]`:            "[i:1,d:3ff0000000000000]",
		`{"b":1,"a":[]}`:     "{s:61=[],s:62=i:1}",
		`{"\u00e9":1,"z":2}`: "{s:7a=i:2,s:c3a9=i:1}",
	} {
		got, err := CanonicalValue([]byte(text))
		if err != nil || got != want {
			t.Errorf("CanonicalValue(%s) = %q, %v; want %q", text, got, err, want)
		}
	}
	for _, v := range []any{1.5, struct{}{}, []any{float32(1)}} {
		if _, err := strictCanonical(v); err == nil {
			t.Errorf("strictCanonical(%#v) gave a form; a value with no JSON reading has none", v)
		}
	}
	if _, err := CanonicalValue([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Error("CanonicalValue admitted a repeated member")
	}
}

// TestCensusWritesEveryLineKind runs Census over a small tree and checks one
// line of every kind it writes.
func TestCensusWritesEveryLineKind(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("corpora/a.json", `{"x":[1,1.0]}`)
	write("corpora/b.json", `{"x":1,"x":2}`)
	write("corpora/unknown/MANIFEST.json", `{"suite":"no-such-suite"}`)
	write("corpora/broken/MANIFEST.json", `{"suite":`)
	write("corpusreaders/testdata/network-spellings.json",
		`{"nonString":[8453],"cases":[{"served":"base"},{"served":"evm:8453"}]}`)
	src, err := os.ReadFile(filepath.Join("testdata", "verification-fee-payloads", "C0-one-attempt-accepted.json"))
	if err != nil {
		t.Fatal(err)
	}
	write("scripts/census/verifier-payloads/C0.json", string(src))
	write("scripts/census/verifier-payloads/R2.json", "")
	var out bytes.Buffer
	if err := Census(root, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"GOPARSE corpora/a.json OK\n",
		"GOVALUE corpora/a.json ",
		"GOPARSE corpora/b.json ERR\n",
		"GOREADER corpora/unknown - REFUSED unknown-suite\n",
		"GOREADER corpora/broken - ERROR ",
		"GOPAYLOAD verifier/C0 accepted/verification_fee_holds\n",
		"GOPAYLOAD verifier/R2 rejected/record_malformed\n",
		"GONETWORK i:8453 x402 None\n",
		"GONETWORK s:62617365 x402 eip155:8453\n",
		"GONETWORK s:65766d3a38343533 x402 evm:8453\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the census has no line %q:\n%s", want, out.String())
		}
	}
	if err := Census(filepath.Join(root, "nowhere"), &out); err == nil {
		t.Error("a census of a missing tree returned no error")
	}
	if got := censusWord("a b\nc\td"); got != "a_b_c_d" {
		t.Errorf("censusWord = %q", got)
	}
}
