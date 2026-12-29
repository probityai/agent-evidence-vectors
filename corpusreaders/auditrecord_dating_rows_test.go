package corpusreaders

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// arRetainedMembers loads the manifest, its anchor trust and every retained
// member's raw file by draft identifier.
func arRetainedMembers(t *testing.T) (arManifest, []arTreeHead, map[string][]byte, map[string]arDating) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(arCorpusDir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest arManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	bodies, expected := map[string][]byte{}, map[string]arDating{}
	for _, v := range manifest.Vectors {
		if v.Expected.Dating == nil {
			continue
		}
		body, err := os.ReadFile(filepath.Join(arCorpusDir, v.File))
		if err != nil {
			t.Fatal(err)
		}
		bodies[v.DraftID], expected[v.DraftID] = body, *v.Expected.Dating
	}
	return manifest, arHeads(&manifest), bodies, expected
}

// TestAuditRecordRevisionOneDatingRows pins each R10 to R16 rule to its own
// member: the unweakened reader reaches the declared result, and disabling the
// rule the row tests moves that member off it.
func TestAuditRecordRevisionOneDatingRows(t *testing.T) {
	manifest, heads, bodies, expected := arRetainedMembers(t)
	key := manifest.Keys.Observer.PublicKey
	cases := []struct{ row, rule string }{
		{"R10", "opentimestamps-tolerance"},
		{"R11", "entry-received-after-anchor"},
		{"R12", "anchor-validation"},
		{"R13", "entry-delegation-root"},
		{"R15", "entry-delegation-root"},
		{"R16", "anchor-validation"},
		{"R29", "anchor-validation"},
		{"R30", "anchor-validation"},
	}
	for _, c := range cases {
		body, ok := bodies[c.row]
		if !ok {
			t.Fatalf("the corpus carries no %s", c.row)
		}
		report, dated := arVerifyRetained(body, manifest.PredicateType, key, arTextPublished, heads, "")
		if report.verdict != "valid" || !dated.equal(expected[c.row]) {
			t.Errorf("%s: got %s and %+v, want valid and %+v", c.row, report.verdict, dated, expected[c.row])
		}
		if _, weakened := arVerifyRetained(body, manifest.PredicateType, key, arTextPublished, heads, c.rule); weakened.equal(expected[c.row]) {
			t.Errorf("%s: disabling %s leaves its dating result unmoved", c.row, c.rule)
		}
	}
	if expected["R14"].DelegationRoot.Result != "not-established" {
		t.Errorf("R14 must report the root not established, never a pass")
	}
}

// TestAuditRecordRevisionOneRejectsFailForOneReason restores the one mutation
// of each malformed entry and requires the parent's result back.
func TestAuditRecordRevisionOneRejectsFailForOneReason(t *testing.T) {
	manifest, heads, bodies, expected := arRetainedMembers(t)
	key := manifest.Keys.Observer.PublicKey
	restore := func(row, parent string, change func(child, from map[string]any)) {
		var child, from map[string]any
		if json.Unmarshal(bodies[row], &child) != nil || json.Unmarshal(bodies[parent], &from) != nil {
			t.Fatalf("%s or %s unreadable", row, parent)
		}
		change(child["retention"].(map[string]any), from["retention"].(map[string]any))
		body, _ := json.Marshal(child)
		if _, dated := arVerifyRetained(body, manifest.PredicateType, key, arTextPublished, heads, ""); !dated.equal(expected[parent]) {
			t.Errorf("%s with its mutation restored dates %+v, want %s's %+v", row, dated, parent, expected[parent])
		}
	}
	restore("R11", "R10", func(child, from map[string]any) {
		child["anchors"].([]any)[1] = from["anchors"].([]any)[1]
	})
	restore("R15", "R13", func(child, from map[string]any) {
		child["validationData"] = from["validationData"]
	})
}

// TestAuditRecordBlockHeightRules holds R29 and R30 to the two sentences of
// Section 4.7.2 they isolate, by moving the held block headers and never the
// member. R29's proof commits to the root of the block after the one it names: it
// dates the record once the named block carries that root. R30's two proofs are in
// blocks whose heights and header times are in opposite orders: with the header
// times exchanged the record is still dated by the lower block.
func TestAuditRecordBlockHeightRules(t *testing.T) {
	manifest, held, bodies, expected := arRetainedMembers(t)
	at := func(height uint64) int {
		for i, head := range held {
			if head.block && head.height == height {
				return i
			}
		}
		t.Fatalf("the manifest holds no block %d", height)
		return -1
	}
	dated := func(row string, heads []arTreeHead) string {
		_, got := arVerifyRetained(bodies[row], manifest.PredicateType, manifest.Keys.Observer.PublicKey, arTextPublished, heads, "")
		if got.Entry != "well-formed" {
			t.Errorf("%s: entry %s %v, want well-formed", row, got.Entry, got.Codes)
		}
		return got.DatedAt
	}
	named, next := at(880012), at(880013)
	carried := append([]arTreeHead(nil), held...)
	carried[named].root = held[next].root
	if expected["R29"].DatedAt != "" || dated("R29", held) != "" {
		t.Error("R29: a proof that does not reach the root at the height it names dates nothing")
	}
	if got := dated("R29", carried); got != held[named].timestamp {
		t.Errorf("R29 with the named block carrying its root: dated %q, want %q", got, held[named].timestamp)
	}
	lower, higher := at(880018), at(880019)
	exchanged := append([]arTreeHead(nil), held...)
	exchanged[lower].timestamp, exchanged[higher].timestamp = held[higher].timestamp, held[lower].timestamp
	if held[lower].timestamp <= held[higher].timestamp {
		t.Error("R30: the lower block must carry the later header time")
	}
	for _, heads := range [][]arTreeHead{held, exchanged} {
		if got := dated("R30", heads); got != heads[lower].timestamp {
			t.Errorf("R30: dated %q, want the lower block's %q", got, heads[lower].timestamp)
		}
	}
}

// TestAuditRecordUnreadableRecordIsNotDated holds X15, and payloads that break each
// clause of what cannot be read, to the text proposed for revision 05: the dating check is not
// evaluated. Under revision 04, whose Appendix B prints X15's entry malformed, the
// same entries are malformed. A record that can be read is dated under both.
// scripts/audit-record-dating-rows-test.py holds the Python reader to the same.
func TestAuditRecordUnreadableRecordIsNotDated(t *testing.T) {
	manifest, heads, bodies, expected := arRetainedMembers(t)
	if want := (arDating{Entry: "not-evaluated", Codes: []string{"entry-record-unreadable"},
		DelegationRoot: arNotEstablished}); !want.equal(expected["X15"]) {
		t.Errorf("X15 declares %+v, want %+v", expected["X15"], want)
	}
	judge := func(change func(envelope map[string]any), text string) (string, string) {
		bundle := arBundle(t, bodies["X15"])
		envelope := bundle["envelope"].(map[string]any)
		change(envelope)
		digest, err := arDigest(envelope)
		if err != nil {
			t.Fatal(err)
		}
		bundle["retention"].(map[string]any)["envelopeDigest"] = digest
		raw, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		report, dated := arVerifyRetained(raw, manifest.PredicateType, manifest.Keys.Observer.PublicKey, text, heads, "")
		return report.verdict, dated.Entry
	}
	carrying := func(payload string) func(map[string]any) {
		return func(envelope map[string]any) {
			envelope["payload"] = base64.StdEncoding.EncodeToString([]byte(payload))
		}
	}
	changes := map[string]func(map[string]any){
		"another payloadType": func(envelope map[string]any) {
			carrying(`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z"}}`)(envelope)
			envelope["payloadType"] = "application/json"
		},
		"payload not base64": func(envelope map[string]any) { envelope["payload"] = "***" },
	}
	for _, payload := range []string{
		"{not json", "[]", "{}", `{"predicate":"text"}`, `{"predicate":{}}`,
		`{"predicate":{"issuedAt":7}}`, `{"predicate":{"issuedAt":"2026-09-19"}}`,
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11"}}`,
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z","n":0.5}}`,
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z","n":9007199254740992}}`,
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z","n":"\ud800"}}`,
		"{\"predicate\":{\"issuedAt\":\"2026-09-19T11:04:11Z\",\"n\":\"\xff\"}}",
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z","n":` + strings.Repeat("[", 130) + strings.Repeat("]", 130) + `}}`,
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z","issuedAt":"2026-09-19T11:04:11Z"}}`,
	} {
		changes[payload] = carrying(payload)
	}
	for name, change := range changes {
		for text, want := range arUnreadableRecordEntry {
			if verdict, entry := judge(change, text); verdict != "malformed" || entry != want {
				t.Errorf("%s under %s: got %s and entry %s, want malformed and %s", name, text, verdict, entry, want)
			}
		}
	}
	for _, payload := range []string{
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z"}}`,
		`{"predicate":{"issuedAt":"2026-09-19T11:04:11Z","delegation":"text"}}`,
	} {
		for text := range arUnreadableRecordEntry {
			if verdict, entry := judge(carrying(payload), text); verdict != "malformed" || entry != "well-formed" {
				t.Errorf("%s under %s: got %s and entry %s, want a malformed record and a well-formed entry", payload, text, verdict, entry)
			}
		}
	}
	if arUnreadableRecordEntry[arTextPublished] != "malformed" || arUnreadableRecordEntry[arTextProposed05] != "not-evaluated" {
		t.Errorf("the reading of each text moved: %v", arUnreadableRecordEntry)
	}
}

// TestAuditRecordKeySetBindsNoParty holds R13 and R25 to what a key set shows: the
// key the chain verifier held, the curve its JWK names and its RFC 7638 thumbprint,
// and never the binding of that key to a party. A reader that reports the binding
// established for a key set disagrees with the corpus.
func TestAuditRecordKeySetBindsNoParty(t *testing.T) {
	manifest, heads, bodies, expected := arRetainedMembers(t)
	key := manifest.Keys.Observer.PublicKey
	// Each member is read under the text it is labelled with: R13 is published,
	// R25 is proposed for revision 05.
	for row, root := range map[string]struct{ family, text string }{
		"R13": {"Ed25519", arTextPublished},
		"R25": {"P-256", arTextProposed05},
	} {
		body, ok := bodies[row]
		if !ok {
			t.Fatalf("the corpus carries no %s", row)
		}
		want := expected[row].DelegationRoot
		if want.Result != "established" || want.Algorithm != root.family || want.Binding != "not-established" {
			t.Errorf("%s: want the root established under %s and the binding not established, got %+v", row, root.family, want)
		}
		var member struct {
			Retention struct {
				ValidationData []struct {
					For, MediaType, Value string
				} `json:"validationData"`
			} `json:"retention"`
		}
		if err := json.Unmarshal(body, &member); err != nil {
			t.Fatal(err)
		}
		var keys []map[string]any
		for _, element := range member.Retention.ValidationData {
			if element.For != "delegation-root" {
				continue
			}
			material, err := base64.StdEncoding.DecodeString(element.Value)
			var set struct {
				Keys []map[string]any `json:"keys"`
			}
			if err != nil || element.MediaType != "application/jwk-set+json" || json.Unmarshal(material, &set) != nil {
				t.Fatalf("%s: the root element is not a readable key set", row)
			}
			keys = set.Keys
		}
		if len(keys) != 1 || keys[0]["x5c"] != nil || keys[0]["x5u"] != nil {
			t.Fatalf("%s: want one key with no certificate, got %v", row, keys)
		}
		if want.Algorithm != keys[0]["crv"] {
			t.Errorf("%s: algorithm %q is not the held key's JWK crv %v", row, want.Algorithm, keys[0]["crv"])
		}
		required := []string{"crv", "kty", "x"}
		if keys[0]["kty"] == "EC" {
			required = append(required, "y")
		}
		members := map[string]any{}
		for _, name := range required {
			members[name] = keys[0][name]
		}
		text, _ := json.Marshal(members)
		sum := sha256.Sum256(text)
		if want.KeyThumbprint != base64.RawURLEncoding.EncodeToString(sum[:]) {
			t.Errorf("%s: keyThumbprint %q is not the RFC 7638 thumbprint of the held key", row, want.KeyThumbprint)
		}
		report, dated := arVerifyRetained(body, manifest.PredicateType, key, root.text, heads, "")
		if report.verdict != "valid" || !dated.equal(expected[row]) {
			t.Errorf("%s: got %s and %+v, want valid and %+v", row, report.verdict, dated, expected[row])
		}
		dated.DelegationRoot.Binding = "established"
		if dated.equal(expected[row]) {
			t.Errorf("%s: a reader reporting the binding established agrees with the corpus", row)
		}
		for _, name := range []string{"ECDSA-" + root.family, "ES256", "EdDSA"} {
			named := dated
			named.DelegationRoot = expected[row].DelegationRoot
			named.DelegationRoot.Algorithm = name
			if named.equal(expected[row]) {
				t.Errorf("%s: a reader reporting the algorithm as %q agrees with the corpus", row, name)
			}
		}
	}
}

// TestAuditRecordKeySetNamesOneCurve holds R26 to R28: a key set whose digest
// equals delegation.rootDigest but that names no single curve of
// arJWKAlgorithms (one X25519 key, two curves, no key) leaves the record valid,
// the entry malformed as unreadable and the root not established.
func TestAuditRecordKeySetNamesOneCurve(t *testing.T) {
	manifest, heads, bodies, expected := arRetainedMembers(t)
	key := manifest.Keys.Observer.PublicKey
	for _, row := range []string{"R26", "R27", "R28"} {
		body, ok := bodies[row]
		if !ok {
			t.Fatalf("the corpus carries no %s", row)
		}
		want := expected[row]
		if want.Entry != "malformed" || len(want.Codes) != 1 || want.Codes[0] != "entry-delegation-root-unreadable" ||
			want.DelegationRoot != arNotEstablished {
			t.Errorf("%s: want the entry unreadable and the root not established, got %+v", row, want)
		}
		report, dated := arVerifyRetained(body, manifest.PredicateType, key, arTextProposed05, heads, "")
		if report.verdict != "valid" || !dated.equal(want) {
			t.Errorf("%s: got %s and %+v, want valid and %+v", row, report.verdict, dated, want)
		}
	}
}
