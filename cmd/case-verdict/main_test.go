package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func caseOf(corpus, id string) string {
	return filepath.Join("..", "..", "corpora", corpus, "cases", id, "case.json")
}

func TestContractExitCodesAndOutput(t *testing.T) {
	for _, tc := range []struct {
		suite, corpus, id, decision string
		code                        int
	}{
		{"owner-checks/v1", "vectors-owner-checks", "all-in-force", "supported", 0},
		{"owner-checks/v1", "vectors-owner-checks", "domain-mismatch", "contradicted", 1},
		{"owner-checks/v1", "vectors-owner-checks", "block-missing", "not_established", 2},
		{"agent-did-identity-binding/v1", "vectors-identity-binding", "web-verified", "verified", 0},
		{"agent-did-identity-binding/v1", "vectors-identity-binding", "payload-altered", "rejected", 1},
		{"agent-did-identity-binding/v1", "vectors-identity-binding", "did-unresolvable", "not_established", 2},
	} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-suite", tc.suite, caseOf(tc.corpus, tc.id), "--json"}, nil, &stdout, &stderr)
		var answer map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil {
			t.Fatalf("%s: %v (%s)", tc.id, err, stderr.String())
		}
		if code != tc.code || answer["decision"] != tc.decision {
			t.Errorf("%s: exit %d decision %v, want %d %s", tc.id, code, answer["decision"], tc.code, tc.decision)
		}
		stdout.Reset()
		if run([]string{"-suite", tc.suite, caseOf(tc.corpus, tc.id)}, nil, &stdout, &stderr) != tc.code ||
			!strings.HasPrefix(stdout.String(), tc.decision+" ") {
			t.Errorf("%s: plain output %q", tc.id, stdout.String())
		}
	}
}

func TestInvalidInputExitsTwoWithNothingOnStdout(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "case.json")
	if err := os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-suite", "owner-checks/v1", broken, "--json"},
		{"-suite", "agent-did-identity-binding/v1", broken},
		{"-suite", "no-such-suite/v1", caseOf("vectors-owner-checks", "all-in-force")},
		{"-suite", "owner-checks/v1", filepath.Join(dir, "other.json")},
		{"-suite", "owner-checks/v1"},
		{"-no-such-flag"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, nil, &stdout, &stderr); code != 2 || stdout.Len() != 0 {
			t.Errorf("%v: exit %d stdout %q", args, code, stdout.String())
		}
	}
}

func TestBatchWritesOneLinePerCase(t *testing.T) {
	stdin := strings.NewReader(caseOf("vectors-owner-checks", "all-in-force") + "\n" +
		filepath.Join(t.TempDir(), "case.json") + "\n")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-suite", "owner-checks/v1", "-batch"}, stdin, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines: %q", len(lines), stdout.String())
	}
	var first, second struct {
		Outcome  string            `json:"outcome"`
		Statuses map[string]string `json:"statuses"`
	}
	if json.Unmarshal([]byte(lines[0]), &first) != nil || json.Unmarshal([]byte(lines[1]), &second) != nil {
		t.Fatal(lines)
	}
	if first.Outcome != "supported/owner_checks_in_force" || first.Statuses["github"] != "in_force" ||
		second.Outcome != "invalid" {
		t.Errorf("%+v %+v", first, second)
	}
}
