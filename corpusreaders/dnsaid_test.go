package corpusreaders_test

// The dns-aid readers judge the corpus tree, not the members' verdicts. Each case
// copies one of the two corpora, makes one change, and requires the reader to
// report it, so a check deleted from dnsaid.go fails here instead of passing a
// damaged corpus as clean. The committed corpora carry one member each that repeats
// a key inside its record or RRset on purpose, so the clean test also holds that
// such a repeat is left to the corpus's own reader.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const (
	dnsSigDir   = "vectors-dns-aid-sig-v01"
	dnsRRsetDir = "vectors-dns-aid-rrset-v01"
)

// dnsAidRewriteMember replaces a member file and re-pins its sha256 in the
// manifest, so the only defect left is the one the case plants in the bytes.
func dnsAidRewriteMember(t *testing.T, dir, id, body string) {
	t.Helper()
	rel := filepath.Join("cases", id+".json")
	writeFile(t, dir, rel, body)
	sum := sha256.Sum256([]byte(body))
	editManifest(t, dir, func(m map[string]any) {
		row := firstRowWhere(t, m, func(r map[string]any) bool { return r["id"] == id })
		row["sha256"] = hex.EncodeToString(sum[:])
		m["corpusDigest"] = dnsAidDigest(t, dir, m)
	})
}

// dnsAidDigest recomputes a staged corpus's digest as the reader does: SHA-256 over the
// member files' bytes, ordered by id. A rewritten member then differs from the committed
// tree only where the test means it to.
func dnsAidDigest(t *testing.T, dir string, m map[string]any) string {
	t.Helper()
	rows := vectorsOf(m)
	files := map[string]string{}
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		row, _ := r.(map[string]any)
		id, _ := row["id"].(string)
		file, _ := row["file"].(string)
		files[id] = file
		ids = append(ids, id)
	}
	sort.Strings(ids)
	h := sha256.New()
	for _, id := range ids {
		body, err := os.ReadFile(filepath.Join(dir, files[id])) // #nosec G304 -- a test reading its own copy
		if err != nil {
			t.Fatal(err)
		}
		h.Write(body)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// dnsAidEditText replaces one span of a staged file's text: a repeated or
// case-folded key cannot be written through a map, so these cases edit bytes.
func dnsAidEditText(t *testing.T, dir, rel, from, to string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	raw, err := os.ReadFile(path) // #nosec G304 -- a test editing its own copy
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), from) {
		t.Fatalf("%s does not contain %q", path, from)
	}
	writeFile(t, dir, rel, strings.Replace(string(raw), from, to, 1))
}

func dnsAidFirstReject(m map[string]any) string {
	for _, item := range vectorsOf(m) {
		if row, ok := item.(map[string]any); ok && row["kind"] == "reject" {
			id, _ := row["id"].(string)
			return id
		}
	}
	return ""
}

func dnsAidFindings() []findingCase {
	return []findingCase{
		{"dns-aid repeated id", dnsSigDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				rows := vectorsOf(m)
				first, _ := rows[0].(map[string]any)
				second, _ := rows[1].(map[string]any)
				second["id"] = first["id"]
			})
		}, "duplicate id"},
		{"dns-aid accept that declares codes", dnsSigDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				setDeep(t, firstRowWhere(t, m, kindIs("accept")), []any{"svcb-claim-absent"}, "expected", "codes")
			})
		}, "does not fit the kind"},
		{"dns-aid reject declared valid", dnsRRsetDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				setDeep(t, firstRowWhere(t, m, kindIs("reject")), "valid", "expected", "verdict")
			})
		}, "does not fit the kind"},
		{"dns-aid unsorted codes", dnsSigDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				setDeep(t, firstRowWhere(t, m, kindIs("reject")), []any{"z-code", "a-code"}, "expected", "codes")
			})
		}, "codes are not sorted"},
		{"dns-aid reject that agrees", dnsSigDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				setDeep(t, firstRowWhere(t, m, kindIs("reject")), "agrees", "expected", "decision")
			})
		}, "does not fit the kind: agrees is an accept"},
		{"dns-aid unknown decision", dnsSigDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				setDeep(t, firstRowWhere(t, m, kindIs("accept")), "maybe", "expected", "decision")
			})
		}, `decision "maybe"`},
		{"dns-aid member outside cases/", dnsRRsetDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				firstRowWhere(t, m, kindIs("reject"))["file"] = "cases/../MANIFEST.json"
			})
		}, "not under cases/"},
		{"dns-aid member file gone", dnsSigDir, func(t *testing.T, dir string) {
			var id string
			editManifest(t, dir, func(m map[string]any) { id = dnsAidFirstReject(m) })
			removeFile(t, dir, filepath.Join("cases", id+".json"))
		}, "member file is missing"},
		{"dns-aid member bytes changed", dnsRRsetDir, func(t *testing.T, dir string) {
			var id string
			editManifest(t, dir, func(m map[string]any) { id = dnsAidFirstReject(m) })
			path := filepath.Join(dir, "cases", id+".json")
			body, err := os.ReadFile(path) // #nosec G304 -- a test editing its own copy
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, dir, filepath.Join("cases", id+".json"), string(body)+"\n")
		}, "sha256 does not recompute"},
		{"dns-aid member names another case", dnsSigDir, func(t *testing.T, dir string) {
			var id string
			editManifest(t, dir, func(m map[string]any) { id = dnsAidFirstReject(m) })
			dnsAidRewriteMember(t, dir, id, `{"case":"some-other-case"}`)
		}, "names another case"},
		{"dns-aid member repeats a member", dnsSigDir, func(t *testing.T, dir string) {
			var id string
			editManifest(t, dir, func(m map[string]any) { id = dnsAidFirstReject(m) })
			dnsAidRewriteMember(t, dir, id, `{"case":"`+id+`","case":"`+id+`"}`)
		}, "the member does not parse"},
		{"dns-aid member carries NaN", dnsRRsetDir, func(t *testing.T, dir string) {
			var id string
			editManifest(t, dir, func(m map[string]any) { id = dnsAidFirstReject(m) })
			dnsAidRewriteMember(t, dir, id, `{"case":"`+id+`","port":NaN}`)
		}, "the member does not parse"},
		{"dns-aid counts disagree", dnsSigDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				counts, _ := m["counts"].(map[string]any)
				counts["accept"] = 99.0
			})
		}, "counts disagree"},
		{"dns-aid corpus digest stale", dnsRRsetDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				m["corpusDigest"] = strings.Repeat("0", 64)
			})
		}, "corpusDigest does not match"},
		// encoding/json gives a struct field the last member whose name matches it without
		// regard to case, while the Python reader reads "expected" exactly.
		{"dns-aid manifest key repeated in another letter case", dnsSigDir, func(t *testing.T, dir string) {
			dnsAidEditText(t, dir, "MANIFEST.json", `"expected": {`,
				`"Expected": {"codes": ["expired"], "decision": "contradicted", "verdict": "invalid"}, "expected": {`)
		}, "twice in one object"},
		{"dns-aid folded key inside the vectors array", dnsRRsetDir, func(t *testing.T, dir string) {
			dnsAidEditText(t, dir, "MANIFEST.json", `"id": "alpn-as-list"`, `"id": "alpn-as-list", "ID": "x"`)
		}, "twice in one object"},
		// U+017F folds to s under Unicode simple folding, which encoding/json applies and a
		// lowercase comparison does not.
		{"dns-aid manifest key repeated under Unicode folding", dnsRRsetDir, func(t *testing.T, dir string) {
			dnsAidEditText(t, dir, "MANIFEST.json", `"suite": "dns-aid-rrset/v1"`,
				`"\u017fuite": "x", "suite": "dns-aid-rrset/v1"`)
		}, "twice in one object"},
		{"dns-aid case file the manifest does not list", dnsRRsetDir, func(t *testing.T, dir string) {
			writeFile(t, dir, filepath.Join("cases", "stray.json"), "{}\n")
		}, "does not list: [stray.json]"},
		{"dns-aid cases directory gone", dnsRRsetDir, func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, "cases")); err != nil {
				t.Fatal(err)
			}
		}, "cases/ cannot be read"},
		{"dns-aid declared code listed twice", dnsRRsetDir, func(t *testing.T, dir string) {
			editManifest(t, dir, func(m map[string]any) {
				setDeep(t, firstRowWhere(t, m, kindIs("reject")), []any{"rrset-malformed", "rrset-malformed"},
					"expected", "codes")
			})
		}, "twice: codes are a set"},
		{"dns-aid sig member repeats a member outside its record", dnsSigDir, func(t *testing.T, dir string) {
			dnsAidRewriteMember(t, dir, "member-duplicate-target",
				`{"case":"member-duplicate-target","now":1,"now":2,"record":{"target":"a","target":"b"}}`)
		}, "the member does not parse"},
	}
}

func TestDNSAidEveryFindingIsReachable(t *testing.T) {
	for _, c := range dnsAidFindings() {
		t.Run(c.name, func(t *testing.T) {
			dir := stage(t, c.dir)
			c.mutate(t, dir)
			got := allFindings(t, dir)
			for _, f := range got {
				if strings.Contains(f, c.want) {
					return
				}
			}
			t.Fatalf("want a finding containing %q, got %v", c.want, got)
		})
	}
}

func TestDNSAidCommittedCorporaAreClean(t *testing.T) {
	for _, dir := range []string{dnsSigDir, dnsRRsetDir} {
		result, err := corpusreaders.Judge(corpusPath(dir))
		if err != nil {
			t.Fatalf("%s: judge: %v", dir, err)
		}
		if !result.OK() || len(result.Members) == 0 {
			t.Fatalf("%s: findings %v, members %d", dir, result.Findings, len(result.Members))
		}
		for _, m := range result.Members {
			if !m.OK() {
				t.Errorf("%s %s: %v", dir, m.ID, m.Findings)
			}
		}
	}
}

func TestDNSAidManifestThatDoesNotParseIsAnError(t *testing.T) {
	dir := stage(t, dnsSigDir)
	editManifest(t, dir, func(m map[string]any) { m["vectors"] = "not a list" })
	if _, err := corpusreaders.Judge(dir); err == nil || !strings.Contains(err.Error(), "does not parse") {
		t.Fatalf("want a parse error, got %v", err)
	}
}

// dnsAidMemberEdit stages the sig corpus, rewrites full-coverage-valid's member file
// through edit (re-pinning its sha256), and returns every finding of the staged tree.
func dnsAidMemberEdit(t *testing.T, edit func(string) string) []string {
	t.Helper()
	const id = "full-coverage-valid"
	dir := stage(t, dnsSigDir)
	raw, err := os.ReadFile(filepath.Join(dir, "cases", id+".json")) // #nosec G304 -- a test editing its own copy
	if err != nil {
		t.Fatal(err)
	}
	body := edit(string(raw))
	if body == string(raw) {
		t.Fatal("the edit changed nothing")
	}
	dnsAidRewriteMember(t, dir, id, body)
	return allFindings(t, dir)
}

func dnsAidWantFinding(t *testing.T, got []string, want string) {
	t.Helper()
	for _, f := range got {
		if strings.Contains(f, want) {
			return
		}
	}
	t.Fatalf("want a finding containing %q, got %v", want, got)
}

const dnsAidCaseLine = "\"case\": \"full-coverage-valid\","

// encoding/json gives a struct field the LAST member whose name matches it without regard
// to case (Unicode simple folding), while the Python reader reads "case" exactly: a member
// file carrying both shows the two rails two different cases.
func TestDNSAidMemberFileKeyRepeatedInAnotherLetterCaseIsAFinding(t *testing.T) {
	for name, edit := range map[string]func(string) string{
		"Case before case": func(s string) string { return strings.Replace(s, "{\n", "{\n \"Case\": \"wrong\",\n", 1) },
		"CASE after case": func(s string) string {
			return strings.Replace(s, dnsAidCaseLine, dnsAidCaseLine+"\n \"CASE\": \"wrong\",", 1)
		},
		"Now beside now": func(s string) string { return strings.Replace(s, "{\n", "{\n \"Now\": 1,\n", 1) },
		"Kid beside kid in jwks": func(s string) string {
			return strings.Replace(s, "\"kid\": \"k1\",", "\"kid\": \"k1\",\n    \"Kid\": \"k2\",", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dnsAidWantFinding(t, dnsAidMemberEdit(t, edit), "in another letter case")
		})
	}
}

// dnsAidPair is a member-file edit that adds two names, at the top of the file and inside
// the key set (both outside the judged record).
func dnsAidPair(first, second string) map[string]func(string) string {
	pair := "\"z" + first + "\": 1, \"z" + second + "\": 2, "
	return map[string]func(string) string{
		"top": func(s string) string { return strings.Replace(s, "{\n", "{\n "+pair, 1) },
		"jwks": func(s string) string {
			return strings.Replace(s, "\"jwks\": {", "\"jwks\": {"+pair, 1)
		},
	}
}

// Ruling 3: the Python readers fold through the table this package writes (simplefold_test.go),
// so a k name written again with the Kelvin sign U+212A is a repeat in both readers.
func TestDNSAidMemberFileKeyRepeatedAsKelvinSignIsAFinding(t *testing.T) {
	edits := map[string]func(string) string{
		"keys and the Kelvin sign spelling": func(s string) string {
			return strings.Replace(s, "\"keys\": [", "\"\u212aeys\": [],\n  \"keys\": [", 1)
		},
		"kid and the Kelvin sign spelling in a key": func(s string) string {
			return strings.Replace(s, "\"kid\": \"k1\",", "\"kid\": \"k1\",\n    \"\u212aid\": \"k2\",", 1)
		},
	}
	for where, edit := range dnsAidPair("k", "\u212a") {
		edits["zk and the Kelvin sign at "+where] = edit
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			dnsAidWantFinding(t, dnsAidMemberEdit(t, edit), "in another letter case")
		})
	}
}

// Ruling 3: pairs strings.EqualFold keeps apart give no finding the same file without them does
// not give: ss and the sharp s U+00DF or the capital sharp s U+1E9E, fi and the ligature U+FB01,
// i and the dotless i U+0131 or the I with dot U+0130.
func TestDNSAidMemberFileSharpSBesideSSIsNotAFinding(t *testing.T) {
	without := allFindings(t, stage(t, dnsSigDir))
	if len(without) != 0 {
		t.Fatalf("the committed sig corpus has findings: %v", without)
	}
	for name, c := range map[string][2]string{
		"ss and the sharp s":         {"ss", "\u00df"},
		"ss and the capital sharp s": {"ss", "\u1e9e"},
		"fi and the fi ligature":     {"fi", "\ufb01"},
		"i and the dotless i":        {"i", "\u0131"},
		"i and the I with dot":       {"i", "\u0130"},
	} {
		for where, edit := range dnsAidPair(c[0], c[1]) {
			t.Run(name+" at "+where, func(t *testing.T) {
				if got := dnsAidMemberEdit(t, edit); len(got) != len(without) {
					t.Fatalf("want the findings of the file without the pair (%v), got %v", without, got)
				}
			})
		}
	}
}

// Ruling 3: the sharp s U+00DF and the capital sharp s U+1E9E are one name under simple
// folding, and so are sigma U+03C3 and final sigma U+03C2.
func TestDNSAidMemberFileCapitalSharpSRepeatingSharpSIsAFinding(t *testing.T) {
	for name, c := range map[string][2]string{
		"the sharp s and the capital sharp s": {"\u00df", "\u1e9e"},
		"sigma and final sigma":               {"\u03c3", "\u03c2"},
		"capital sigma and final sigma":       {"\u03a3", "\u03c2"},
	} {
		for where, edit := range dnsAidPair(c[0], c[1]) {
			t.Run(name+" at "+where, func(t *testing.T) {
				dnsAidWantFinding(t, dnsAidMemberEdit(t, edit), "in another letter case")
			})
		}
	}
}

// encoding/json reads each lone surrogate escape as U+FFFD, so "z\ud800" and "z\udc00" are one
// name twice here; the RRset reader refuses the same bytes as rrset-malformed (a lone surrogate
// is not I-JSON text), so the two readers do not read two names where this one reads one.
func TestDNSAidRRsetMemberFileLoneSurrogateNamesAreAFinding(t *testing.T) {
	const id = "two-records-bare-alpn"
	for name, pair := range map[string]string{
		"high and low":     `"z\ud800": 1, "z\udc00": 2, `,
		"U+FFFD and high":  `"z\ufffd": 1, "z\ud800": 2, `,
		"raw bytes ff, fe": "\"z\xff\": 1, \"z\xfe\": 2, ",
	} {
		t.Run(name, func(t *testing.T) {
			dir := stage(t, dnsRRsetDir)
			raw, err := os.ReadFile(filepath.Join(dir, "cases", id+".json")) // #nosec G304 -- a test editing its own copy
			if err != nil {
				t.Fatal(err)
			}
			body := strings.Replace(string(raw), "{\n", "{\n "+pair, 1)
			if body == string(raw) {
				t.Fatal("the edit changed nothing")
			}
			dnsAidRewriteMember(t, dir, id, body)
			dnsAidWantFinding(t, allFindings(t, dir), "does not parse")
		})
	}
}

func TestDNSAidMemberFileCaseRepeatedAsCaseBeforeIsAFinding(t *testing.T) {
	got := dnsAidMemberEdit(t, func(s string) string {
		return strings.Replace(s, "{\n", "{\n \"Case\": \"wrong\",\n", 1)
	})
	dnsAidWantFinding(t, got, "\"case\" twice in one object (in another letter case)")
}

func TestDNSAidMemberFileCaseRepeatedAsCaseAfterWithTheSameValueIsAFinding(t *testing.T) {
	got := dnsAidMemberEdit(t, func(s string) string {
		return strings.Replace(s, dnsAidCaseLine, dnsAidCaseLine+"\n \"Case\": \"full-coverage-valid\",", 1)
	})
	dnsAidWantFinding(t, got, "\"Case\" twice in one object (in another letter case)")
}

// U+017F (long s) folds to s under Unicode simple folding, which encoding/json applies.
func TestDNSAidMemberFileCaseRepeatedAsLongSIsAFinding(t *testing.T) {
	got := dnsAidMemberEdit(t, func(s string) string {
		return strings.Replace(s, "{\n", "{\n \"caſe\": \"wrong\",\n", 1)
	})
	dnsAidWantFinding(t, got, "twice in one object (in another letter case)")
}

// The judged member is exempt from the strict reading by its exact name only: a repeat in
// a member whose name differs from it by case, in another member, or a second top-level
// "record" is a finding; a repeat inside "record" itself, exact or folded, is left to the
// corpus's own reader, which names it as the member's verdict.
func TestDNSAidJudgedMemberExemptionCoversOnlyTheExactNamedMember(t *testing.T) {
	for name, c := range map[string]struct {
		edit    func(string) string
		finding bool
	}{
		"repeat inside Record": {func(s string) string {
			return strings.Replace(s, "{\n", "{\n \"Record\": {\"a\": 1, \"a\": 2},\n", 1)
		}, true},
		"repeat inside jwks": {func(s string) string {
			return strings.Replace(s, "\"jwks\": {", "\"jwks\": {\"z\": 1, \"z\": 2,", 1)
		}, true},
		"repeat inside rrset of the sig corpus": {func(s string) string {
			return strings.Replace(s, "{\n", "{\n \"rrset\": {\"a\": 1, \"a\": 2},\n", 1)
		}, true},
		"record given twice": {func(s string) string {
			return strings.Replace(s, "{\n", "{\n \"record\": {},\n", 1)
		}, true},
		"Record beside record": {func(s string) string {
			return strings.Replace(s, "{\n", "{\n \"Record\": {},\n", 1)
		}, true},
		"exact repeat inside record": {func(s string) string {
			return strings.Replace(s, "\"record\": {", "\"record\": {\"q\": 1, \"q\": 2,", 1)
		}, false},
		"folded repeat inside record": {func(s string) string {
			return strings.Replace(s, "\"record\": {", "\"record\": {\"q\": 1, \"Q\": 2,", 1)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			got := dnsAidMemberEdit(t, c.edit)
			if c.finding != (len(got) > 0) {
				t.Fatalf("want a finding: %v, got %v", c.finding, got)
			}
		})
	}
}

// Whatever the tree holds, Judge returns a finding or an error, never a panic: a member file
// that is not an object, is empty or nests 100000 deep, a manifest nesting as deep, and a
// cases/ entry that is a directory, a dotfile or a symlink.
func TestDNSAidReaderNeverPanicsOnAMalformedTree(t *testing.T) {
	deep := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	deepObject := strings.Repeat("{\"a\":", 100000) + "1" + strings.Repeat("}", 100000)
	for name, body := range map[string]string{
		"top-level array":    "[1,2]",
		"top-level scalar":   "5",
		"top-level null":     "null",
		"empty file":         "",
		"array 100000 deep":  deep,
		"object 100000 deep": deepObject,
		"record 100000 deep": "{\"case\":\"full-coverage-valid\",\"record\":" + deep + "}",
		"not UTF-8":          "{\"case\":\"\xff\"}",
		"trailing garbage":   "{\"case\":\"full-coverage-valid\"} x",
		"two values":         "{\"case\":\"full-coverage-valid\"} {}",
	} {
		t.Run("member "+name, func(t *testing.T) {
			if got := dnsAidMemberEdit(t, func(string) string { return body }); len(got) == 0 {
				t.Fatal("no finding")
			}
		})
	}
	for name, manifest := range map[string]string{
		"manifest array 100000 deep":  deep,
		"manifest object 100000 deep": "{\"vectors\":[],\"x\":" + deepObject + "}",
	} {
		t.Run(name, func(t *testing.T) {
			dir := stage(t, dnsRRsetDir)
			writeFile(t, dir, "MANIFEST.json", manifest)
			if result, err := corpusreaders.Judge(dir); err == nil && result.OK() {
				t.Fatal("a manifest nesting 100000 deep judged clean")
			}
		})
	}
	for name, plant := range map[string]func(dir string) error{
		"subdirectory": func(dir string) error { return os.Mkdir(filepath.Join(dir, "cases", "sub"), 0o750) },
		"dotfile": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "cases", ".hidden.json"), []byte("{}"), 0o600)
		},
		"symlink": func(dir string) error {
			return os.Symlink(filepath.Join(dir, "MANIFEST.json"), filepath.Join(dir, "cases", "link.json"))
		},
	} {
		t.Run("cases entry "+name, func(t *testing.T) {
			dir := stage(t, dnsRRsetDir)
			if err := plant(dir); err != nil {
				t.Fatal(err)
			}
			dnsAidWantFinding(t, allFindings(t, dir), "does not list")
		})
	}
}
