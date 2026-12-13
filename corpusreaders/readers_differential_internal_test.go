package corpusreaders

// The Python and Go readers of one corpus are one contract. This test runs both
// over the same inputs and fails on every record they answer differently: every
// committed member of the corpus, and every record made from a few of them by
// putting each hostile JSON fragment at each position, removing each member,
// renaming each member and naming it twice. Hand-picked members pin the verdicts;
// this is what finds the input nobody picked.
//
// It needs python3 and fails without it: a differential with one reader is not a
// differential.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// pyDescriptor answers one base64 record per input line, as the Python reader does.
const pyDescriptor = `
import base64, json, sys
from agent_evidence_vectors import descriptordigest as reader
for line in sys.stdin:
    raw = base64.b64decode(line)
    try:
        record = reader.parse_record(raw.decode("utf-8"))
    except ValueError:
        print("unreadable")
        continue
    answer = reader.judge(record)
    kept = reader.retained(record)
    print(answer["decision"], answer["reason"], kept["digestsEqual"], kept["pin"].encode("utf-8", "replace").hex(),
          kept["observation"].encode("utf-8", "replace").hex())
`

// pyAuthority is the same for the authority reader, whose verify takes a path.
const pyAuthority = `
import base64, sys, tempfile, pathlib
from agent_evidence_vectors import authoritydispatch as reader
here = pathlib.Path(tempfile.mkdtemp())
for line in sys.stdin:
    record, dispatched = (base64.b64decode(part) for part in line.split())
    (here / "record.json").write_bytes(record)
    (here / "dispatched.bin").write_bytes(dispatched)
    try:
        answer = reader.verify(here / "record.json")
    except Exception:
        print("unreadable")
        continue
    print(answer["decision"], answer["reason"])
`

func askPython(t *testing.T, program string, lines []string) []string {
	t.Helper()
	packaging, err := filepath.Abs(filepath.Join("..", "packaging"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-c", program) // #nosec G204 -- a fixed program over this repository's own package
	cmd.Env = append(os.Environ(), "PYTHONPATH="+packaging, "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		t.Fatalf("the Python reader did not run: %v\n%s", err, errs.String())
	}
	var answers []string
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(make([]byte, 1<<20), 1<<24)
	for scanner.Scan() {
		answers = append(answers, scanner.Text())
	}
	if len(answers) != len(lines) {
		t.Fatalf("the Python reader answered %d of %d records\n%s", len(answers), len(lines), errs.String())
	}
	return answers
}

// fragments are the raw JSON texts put at each position, well formed or not.
func fragments() []string {
	out := []string{
		"null", "true", "false", "0", "5", "-0", "-0.0", "1.0", "1.5", "0.5", "100", "100.0", "1e2", "1E+2",
		"9007199254740991", "-9007199254740991", "9007199254740992", "-9007199254740992",
		"9007199254740991.0", "9007199254740991.4", "1.0000000000000000001", "1e-400", "1e-2000000",
		"0e2000000", "0e99999999999999999999", "1e-99999999999999999999", "1e308", "1e309", "1e400", "-1e400",
		"0e1000000", "0e1000001", "0e-1000000", "0e-1000001", "-0e1000001", "0.0e1000001", "0.0e-1000000",
		"0e1000000000000000000", "-0e1000000000000000000", "0e-1000000000000000000", "0e9223372036854775807",
		"0.5e-9223372036854775808",
		"1" + strings.Repeat("0", 5000), "1" + strings.Repeat("0", 400), "01", "+1", "1.", ".5", "NaN", "Infinity", "-Infinity",
		`""`, `"x"`, `"absent"`, `"not-a-digest"`, `"` + tddNDI + `"`, `"` + tddNDIO + `"`, `"` + tddWhole + `"`,
		`"\ud800"`, `"\udc00x"`, `"\ud800\ud800"`, `"😀"`, `"﷐"`, `"﷏"`, `"ﷰ"`,
		`"￿"`, `"￾"`, `"🿾"`, `"􏿿"`, `"�"`, `"\u0000"`, `"<>&"`,
		`"  "`, `"\/\b\f\n\r\t"`, "\"﷐\"", "\"\U0001FFFF\"", "\"\U0001F600\"", "\"\xff\"",
		"\"\xed\xa0\x80\"", "\"\t\"",
		"{}", "[]", "[1.5]", "[null]", `{"a":1}`, `{"a":1,"a":2}`, `{"a":1.5}`, `{"\ud800":1}`,
		`{"\ud800":1,"\udc00":2}`, `{"\ud800":1,"a":1,"a":2}`, `{"a":"\ud800","a":"x"}`, `{"﷐":1}`,
		`{"_meta":"\ud800"}`, `{"description":1.5}`, `{"restoredAt":"2026-10-03T11:59:20Z"}`,
		"{", `"`, "1 2",
	}
	for _, depth := range []int{124, 125, 126, 127, 128, 129, 200, 12000} {
		out = append(out, strings.Repeat("[", depth)+strings.Repeat("]", depth))
	}
	return out
}

const slot = "differential-slot"

// variants rewrites one record at every position. The fragment is spliced as text,
// so bytes encoding/json would refuse or repair reach both readers unchanged.
func variants(t *testing.T, seed []byte, under []string) []string {
	t.Helper()
	var tree any
	decoder := json.NewDecoder(bytes.NewReader(seed))
	decoder.UseNumber()
	if err := decoder.Decode(&tree); err != nil {
		t.Fatalf("a seed does not parse: %v", err)
	}
	var out []string
	render := func(find, put string) {
		body, err := json.Marshal(tree)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Replace(string(body), find, put, 1))
	}
	quoted := `"` + slot + `"`
	var walk func(node any, path []string)
	walk = func(node any, path []string) {
		visit := func(name string, value any, set func(any)) {
			here := append(slices.Clone(path), name)
			inScope := len(under) == 0 || slices.Contains(under, here[0])
			if inScope {
				set(slot)
				for _, fragment := range fragments() {
					render(quoted, fragment)
				}
				set(value)
			}
			walk(value, here)
		}
		switch typed := node.(type) {
		case map[string]any:
			for _, name := range slices.Sorted(maps.Keys(typed)) {
				value := typed[name]
				visit(name, value, func(next any) { typed[name] = next })
				if len(under) != 0 && !slices.Contains(under, append(slices.Clone(path), name)[0]) {
					continue
				}
				// The member removed, renamed in another case or to a faulty name, and named twice.
				delete(typed, name)
				render(slot, "")
				for _, key := range []string{strings.ToUpper(name[:1]) + name[1:], strings.ToUpper(name), name + "﷐", slot} {
					typed[key] = value
					render(quoted+":", `"\ud800":`)
					delete(typed, key)
				}
				typed[name] = value
				typed[slot] = value
				render(quoted+":", fmt.Sprintf("%q:", name))
				delete(typed, slot)
			}
		case []any:
			for i, value := range typed {
				visit(fmt.Sprint(i), value, func(next any) { typed[i] = next })
			}
		}
	}
	walk(tree, nil)
	return out
}

func memberRecords(t *testing.T, corpus string) map[string][]byte {
	t.Helper()
	found, err := filepath.Glob(filepath.Join("..", "corpora", corpus, "cases", "*", "record.json"))
	if err != nil || len(found) == 0 {
		t.Fatalf("no members under %s: %v", corpus, err)
	}
	out := map[string][]byte{}
	for _, path := range found {
		body, err := os.ReadFile(path) // #nosec G304 -- a test reading its own corpus
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(filepath.Dir(path))] = body
	}
	return out
}

func compare(t *testing.T, inputs []string, mine, theirs []string) {
	t.Helper()
	different := 0
	for i := range inputs {
		if mine[i] == theirs[i] {
			continue
		}
		if different++; different <= 25 {
			t.Errorf("record %.600q\n  Go     %s\n  Python %s", inputs[i], mine[i], theirs[i])
		}
	}
	if different > 0 {
		t.Fatalf("the two readers answer %d of %d records differently", different, len(inputs))
	}
}

func TestDifferentialDescriptorDigestReaders(t *testing.T) {
	members := memberRecords(t, "vectors-tool-descriptor-digest")
	var inputs []string
	for _, name := range slices.Sorted(maps.Keys(members)) {
		inputs = append(inputs, string(members[name]))
	}
	for _, seed := range []string{
		"match-descriptor-unchanged", "match-non-string-description-is-empty", "match-whole-descriptor-ignores-meta",
		"match-integer-valued-number-notation", "contradicted-output-schema-retyped", "gap-pin-without-profile",
		"gap-profiles-differ-digests-coincide",
	} {
		body, ok := members[seed]
		if !ok {
			t.Fatalf("no seed %s", seed)
		}
		inputs = append(inputs, variants(t, body, nil)...)
	}
	inputs = append(inputs, fragments()...)
	// Tokens of a million digits, once each rather than at every position: equal in
	// value to the covered 100.0 they replace, with a decimal exponent just inside
	// and just past the bound.
	notation := string(members["match-integer-valued-number-notation"])
	zeros := strings.Repeat("0", 1_000_000)
	for _, token := range []string{
		"100" + zeros + "e-1000000", "100." + zeros, "100" + zeros + "0e-1000001", "100." + zeros + "0", "1" + zeros + "e-999998",
		// A long mantissa a float64 reading gets wrong: strconv stops accumulating the
		// written exponent once it reaches 10000, so a six-digit one is misread.
		"100" + zeros[:100000] + "e-100000", "10" + zeros[:200000] + "e-199999", "100." + zeros[:100000],
	} {
		inputs = append(inputs, strings.Replace(notation, `"maximum": 100.0`, `"maximum": `+token, 1))
	}
	// One fragment at one position cannot make the two sides disagree with each other:
	// set both sides' digest, then both sides' profile, to every pair of strings.
	strs := []string{`"x"`, `"\ud800"`, `"\udc00"`, `"\ufffd"`, "\"\ufffd\"", `"\ufdd0"`, "\"\ufdd0\"",
		`"\ud83f\udffe"`, `"` + tddNDI + `"`, `"` + tddWhole + `"`}
	for _, member := range []string{"digest", "profile"} {
		for _, first := range strs {
			for _, second := range strs {
				inputs = append(inputs, string(tddSeedWith(t, member, first, second)))
			}
		}
	}
	lines := make([]string, len(inputs))
	mine := make([]string, len(inputs))
	seen := map[string]bool{}
	for i, input := range inputs {
		lines[i] = base64.StdEncoding.EncodeToString([]byte(input))
		record, err := tddRead([]byte(input))
		if err != nil {
			mine[i] = "unreadable"
		} else {
			got, kept := tddDecide(record), tddRetain(record)
			mine[i] = fmt.Sprintf("%s %s %s %x %x", got.Decision, got.Reason, kept.DigestsEqual, kept.Pin, kept.Observation)
		}
		seen[strings.Join(strings.Fields(mine[i])[:min(2, len(strings.Fields(mine[i])))], " ")] = true
	}
	compare(t, inputs, mine, askPython(t, pyDescriptor, lines))
	// The set is only as broad as the answers it draws: every one must be reached.
	want := []string{
		"unreadable", "match descriptor_unchanged", "contradicted descriptor_changed", "gap profile_absent",
		"gap profiles_differ", "refused record_not_ijson", "refused contract_id_missing", "refused contract_id_unknown",
		"refused side_incomplete", "refused profile_unknown", "refused descriptor_not_canonicalizable",
		"refused digest_not_recomputed",
	}
	for _, answer := range want {
		if !seen[answer] {
			t.Errorf("no input drew %q", answer)
		}
	}
	t.Logf("compared %d descriptor records", len(inputs))
}

func TestDifferentialAuthorityRestore(t *testing.T) {
	members := memberRecords(t, "vectors-authority-at-dispatch")
	dispatched := func(name string) []byte {
		body, err := os.ReadFile(filepath.Join("..", "corpora", "vectors-authority-at-dispatch", "cases", name, "dispatched.bin")) // #nosec G304 -- a test reading its own corpus
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	var inputs, lines []string
	add := func(name, record string) {
		inputs = append(inputs, record)
		lines = append(lines, base64.StdEncoding.EncodeToString([]byte(record))+" "+
			base64.StdEncoding.EncodeToString(dispatched(name)))
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		add(name, string(members[name]))
	}
	instants := []string{
		"2026-10-03T11:59:20Z", "2026-10-03T11:59:19Z", "2026-10-03T11:59:21Z", "2026-10-03T11:59:30+00:00",
		"2026-10-03T12:59:20+01:00", "2026-10-03T11:59:20.000001Z", "2026-10-03T11:59:20.0000001Z",
		"2026-10-03T11:59:30.0000001Z", "2026-10-03 11:59:20Z", "2026-10-03t11:59:20z", "2026-10-03T11:59:20",
		"2026-10-03T11:59:20+0000", "2026-10-03T11:59:20+24:00", "2026-10-03T11:59:20+00:60",
		"2026-10-03T11:59:20,5Z", "2026-10-03T9:59:20Z", "2026-10-03T24:00:00Z", "2026-10-03T11:59:60Z",
		"2026-02-30T11:59:20Z", "0000-01-01T00:00:00Z", "0000-12-31T00:00:00Z", "0001-01-01T00:00:00Z",
		"0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59Z", "9999-12-31T23:59:59-23:59", "2026-10-03T11:59:20Z\n",
		"2026-10-03", "soon", "", "2026-13-03T11:59:20Z", "2026-00-03T11:59:20Z", "2026-10-00T11:59:20Z",
		"2026-10-32T11:59:20Z", "2026-10-03T11:60:20Z", "2026-10-03T11:59:61Z", "2026-10-03T25:00:00Z",
		"2026-12-31T24:00:00Z", "2026-10-03T23:59:59.999999Z",
	}
	for _, name := range []string{"allow-restore-suspend-resume-rechecked", "restore-queued-retry-not-rechecked"} {
		body, ok := members[name]
		if !ok {
			t.Fatalf("no seed %s", name)
		}
		for _, record := range variants(t, body, []string{"restore"}) {
			add(name, record)
		}
		for _, instant := range instants {
			quoted, err := json.Marshal(instant)
			if err != nil {
				t.Fatal(err)
			}
			for _, member := range []string{`"restoredAt": `, `"observedAt": `, `"decisionTime": `, `"notBefore": `, `"expiresAt": `} {
				start := bytes.Index(body, []byte(member))
				if start < 0 {
					t.Fatalf("no %s in %s", member, name)
				}
				start += len(member)
				end := start + 1 + bytes.IndexByte(body[start+1:], '"') + 1
				changed := string(body[:start]) + string(quoted) + string(body[end:])
				add(name, changed)
				// Two faults at once: the reader that checks in order names the
				// earlier one, whichever check reads the instant.
				add(name, strings.Replace(changed, `"contractId": `, `"contractIdX": `, 1))
			}
		}
		// Member names read exactly: a case variant alone is absent, and beside the
		// exact name it is not read.
		for _, swap := range [][2]string{
			{`"observedAt": `, `"ObservedAt": `},
			{`"observedAt": `, `"OBSERVEDAT": "2026-10-03T11:59:59Z", "observedAt": `},
			{`"observedAt": "2026-10-03T11:59:30Z"`, `"observedAt": "2026-10-03T11:59:30Z", "OBSERVEDAT": "2026-10-03T11:59:10Z"`},
			{`"restoredAt": `, `"RestoredAt": `},
			{`"tool": "ticket.create"`, `"tool": "ticket.create", "TOOL": "other.tool"`},
			{`"target": `, `"TARGET": "queue/other", "target": `},
		} {
			add(name, strings.Replace(string(body), swap[0], swap[1], 1))
		}
	}
	mine := make([]string, len(inputs))
	for i, input := range inputs {
		raw, err := base64.StdEncoding.DecodeString(strings.Fields(lines[i])[1])
		if err != nil {
			t.Fatal(err)
		}
		mine[i] = "unreadable"
		record, err := atdRead([]byte(input))
		if err != nil {
			continue
		}
		got, err := atdDecide(record, atdMatchesApproval(record, raw),
			atdRestoreNotRechecked([]byte(input), record.Evidence.ObservedAt))
		if err == nil {
			mine[i] = got.Decision + " " + got.Reason
		}
	}
	compare(t, inputs, mine, askPython(t, pyAuthority, lines))
	for _, answer := range []string{"unreadable", "allow authorized", "deny restore_authority_not_rechecked", "deny grant_revoked"} {
		if !slices.Contains(mine, answer) {
			t.Errorf("no input drew %q", answer)
		}
	}
	t.Logf("compared %d authority records", len(inputs))
}
