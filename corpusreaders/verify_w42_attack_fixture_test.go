//go:build w42attack

package corpusreaders

// The attack comparison of verify_w42_attack_test.go must refuse a damaged fixture rather
// than read it as agreement: a fixture cut short at a line boundary, a line without its
// hex body or with an empty or non-hex one, and a run with no fixture directory. Each case
// builds a tiny fixture, runs the comparison in a child test process against it, and
// requires the child to fail with the message that names the damage. The undamaged
// fixture is the positive control: the same child passes on it.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func attackFixtureLines(hexBody string, drop bool) string {
	var b strings.Builder
	for _, suite := range []string{"hbc", "ial", "dne"} {
		line := map[string]string{"suite": suite, "tag": "x:scalar", "hex": hexBody,
			"decision": "reject", "reason": "record_malformed"}
		if drop {
			delete(line, "hex")
		}
		out, _ := json.Marshal(line)
		b.Write(out)
		b.WriteByte('\n')
	}
	return b.String()
}

func runAttackComparison(t *testing.T, records, counts string, setDir bool) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "records.jsonl"), []byte(records), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "records-count.json"), []byte(counts), 0o600); err != nil {
		t.Fatal(err)
	}
	// #nosec G204 -- the test re-runs its own binary on one named test
	cmd := exec.Command(os.Args[0], "-test.run=^TestAttackReadersAgreeWithPythonOnEveryMutant$", "-test.count=1", "-test.v")
	env := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "AEV_W42_ATTACK=") {
			env = append(env, kv)
		}
	}
	if setDir {
		env = append(env, "AEV_W42_ATTACK="+dir)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestTheAttackComparisonRefusesADamagedFixture(t *testing.T) {
	one := hex.EncodeToString([]byte("1"))
	good := `{"dne": 1, "hbc": 1, "ial": 1}`
	if out, err := runAttackComparison(t, attackFixtureLines(one, false), good, true); err != nil {
		t.Fatalf("the undamaged fixture must pass: %v\n%s", err, out)
	}
	cases := []struct {
		name, records, counts, want string
		setDir                      bool
	}{
		{"a fixture shorter than the generator wrote", attackFixtureLines(one, false), `{"dne": 2, "hbc": 1, "ial": 1}`, "the generator wrote", true},
		{"a line without its hex body", attackFixtureLines("", true), good, "lacks a field", true},
		{"a line with an empty hex body", attackFixtureLines("", false), good, "has an empty field", true},
		{"a line whose body is not hex", attackFixtureLines("zz", false), good, "is not hex", true},
		{"no fixture directory", attackFixtureLines(one, false), good, "not set", false},
	}
	for _, c := range cases {
		out, err := runAttackComparison(t, c.records, c.counts, c.setDir)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: the comparison must fail naming %q; error %v, output:\n%s", c.name, c.want, err, out)
		}
	}
}
