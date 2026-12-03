package corpusreaders_test

// The identity-binding reader derives every decision from the envelope and the
// resolution fixtures. The cases below swap one member's file for another's, or
// damage one, and require the reader to report the move. A reader that echoed
// the declared decision passes the committed corpus and fails every case here.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const ibDir = "vectors-identity-binding"

// ibStage copies the corpus and writes body over member/name.
func ibStage(t *testing.T, member, name string, body []byte) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), ibDir)
	copyTree(t, corpusPath(ibDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func ibRead(t *testing.T, member, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(ibDir), "cases", member, name)) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestIdentityBindingCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(ibDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["verified"] == 0 || counts["rejected"] == 0 || counts["not_established"] == 0 {
		t.Fatalf("all three decisions must be present: %v", counts)
	}
}

func TestIdentityBindingEachCheckMovesTheVerdict(t *testing.T) {
	cases := []struct {
		member, file, from, want string
	}{
		{"web-verified", "envelope.json", "payload-altered", "derived rejected/signature_invalid"},
		{"web-verified", "envelope.json", "key-not-in-authentication", "derived rejected/key_not_authorized"},
		// A July signature against a record proven in April claims a time after its own proof.
		{"web-signed-before-rotation", "envelope.json", "web-key-rotated-out", "derived rejected/signed_after_proven"},
		{"wba-verified", "did-alice.json", "wba-deactivated-before-signing", "derived rejected/key_rotated_out"},
		{"wba-verified", "did-alice.json", "wba-fingerprint-mismatch", "derived rejected/binding_fingerprint_mismatch"},
		{"wba-fingerprint-mismatch", "did-alice.json", "wba-verified", "derived rejected/signature_invalid"},
		{"wba-verified", "envelope.json", "did-unresolvable", "derived not_established/did_unresolvable"},
		{"web-verified", "case.json", "web-signing-time-unproven", "derived not_established/signing_time_unproven"},
		{"web-verified", "did-alice.json", "web-history-observed-unstated", "derived not_established/history_unobserved"},
		{"web-verified", "envelope.json", "web-forward-dated", "derived rejected/signed_after_proven"},
		{"web-history-observed-unstated", "envelope.json", "payload-altered", "derived rejected/signature_invalid"},
		{"web-signing-time-unproven", "envelope.json", "key-not-in-authentication", "derived rejected/key_not_authorized"},
		{"wba-verified", "envelope.json", "did-malformed", "derived rejected/did_malformed"},
		{"web-verified", "envelope.json", "subject-swap", "derived rejected/signer_not_subject"},
		{"payload-altered", "envelope.json", "web-verified", "the signature verifies: true"},
		{"web-backdated-after-rotation", "case.json", "web-signed-before-rotation", "derived verified/subject_bound"},
		{"web-signed-before-rotation", "case.json", "web-backdated-after-rotation", "derived rejected/key_rotated_out"},
		{"web-forward-dated", "envelope.json", "web-verified", "derived verified/subject_bound"},
	}
	for _, tc := range cases {
		t.Run(tc.member+" with "+tc.file+" of "+tc.from, func(t *testing.T) {
			dir := ibStage(t, tc.member, tc.file, ibRead(t, tc.from, tc.file))
			got := scDerived(t, dir, tc.member)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("want a finding containing %q, got %q", tc.want, got)
			}
		})
	}
}

func TestIdentityBindingUnreadableInputsAreFindings(t *testing.T) {
	cases := []struct {
		member, file string
		body         string
		want         string
	}{
		{"web-verified", "case.json", "{", "case.json does not parse"},
		{"web-verified", "envelope.json", "[]", "envelope.json is not a JSON object"},
		{"web-verified", "envelope.json", `{"payload":"!!","signatures":[{"keyid":"x"}]}`, "the payload is not base64"},
		{"web-verified", "envelope.json", `{"payload":"e30=","signatures":[]}`, "carries no signature"},
		{"web-verified", "did-alice.json", "{", "did-alice.json does not parse"},
		{"web-verified", "envelope.json", `{"payload":"eyJzaWduZWRBdCI6Im5vdyJ9","signatures":[{"keyid":"x"}]}`, "is not a string"},
		{"web-verified", "case.json", `{"envelope":"envelope.json","provenAt":null}`, "provenAt <nil> is not an RFC 3339 instant"},
		{"web-verified", "case.json", `{"envelope":"envelope.json","provenAt":5}`, "provenAt 5 is not an RFC 3339 instant"},
		{"web-verified", "case.json", `{"envelope":"envelope.json","provenAt":"2026-03-10 12:01:00Z"}`, "is not an RFC 3339 instant"},
		{"web-verified", "case.json", `{"envelope":"../web-verified/envelope.json"}`, "is not a file name inside the case directory"},
		{"web-verified", "case.json", `{"envelope":"envelope.json","resolutions":[]}`, "resolutions is not a JSON object"},
		{"web-verified", "case.json", `{"envelope":"envelope.json","resolutions":{"did:web:agents.example.com:alice":null}}`, "resolution <nil> is not a file name inside the case directory"},
		{"web-verified", "case.json", `{"envelope":"envelope.json","provenAt":"2026-03-10T12:01:00Z","provenAt":"2026-03-10T12:01:00Z"}`, "does not parse"},
		{"web-verified", "did-alice.json", `{"observedAt":5,"versions":[]}`, "observedAt 5 is not an RFC 3339 instant"},
		{"web-verified", "did-alice.json", `{"observedAt":null,"versions":[]}`, "is not an RFC 3339 instant"},
		{"web-verified", "did-alice.json", `{"versions":{}}`, "versions is not a list"},
		{"web-verified", "did-alice.json", `{"versions":[{"didDocument":[],"didDocumentMetadata":{}}]}`, "didDocument is not a JSON object"},
		{"web-verified", "did-alice.json", `{"versions":[{"didDocument":{},"didDocumentMetadata":{"updated":"2026-01-05"}}]}`, "is not an RFC 3339 instant"},
	}
	for _, tc := range cases {
		t.Run(tc.file+" "+tc.want, func(t *testing.T) {
			dir := ibStage(t, tc.member, tc.file, []byte(tc.body))
			got := scDerived(t, dir, tc.member)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("want a finding containing %q, got %q", tc.want, got)
			}
		})
	}
}

func TestIdentityBindingMissingResolutionFileIsUnresolvable(t *testing.T) {
	copied := filepath.Join(t.TempDir(), ibDir)
	copyTree(t, corpusPath(ibDir), copied)
	if err := os.Remove(filepath.Join(copied, "cases", "web-verified", "did-alice.json")); err != nil {
		t.Fatal(err)
	}
	got := scDerived(t, copied, "web-verified")
	for _, want := range []string{"did-alice.json is declared and absent", "derived not_established/did_unresolvable"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
}

func TestIdentityBindingDamagedManifestIsAFinding(t *testing.T) {
	copied := filepath.Join(t.TempDir(), ibDir)
	copyTree(t, corpusPath(ibDir), copied)
	path := filepath.Join(copied, corpusreaders.ManifestName)
	raw, err := os.ReadFile(path) // #nosec G304 -- a test reading its own copy
	if err != nil {
		t.Fatal(err)
	}
	damaged := strings.Replace(string(raw), `"subject_bound"`, `"subject_bound "`, 1)
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := corpusreaders.Judge(copied)
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if len(result.Findings) == 0 || !strings.Contains(result.Findings[0], "corpusDigest") {
		t.Fatalf("want a corpusDigest finding, got %v", result.Findings)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := corpusreaders.Judge(copied); err == nil {
		t.Fatal("an unparseable manifest must be an error")
	}
}

// ibPayload rewrites web-verified's envelope over a new payload; the signature
// no longer verifies, which is beside the point: the payload must not load.
func ibPayload(t *testing.T, payload string) []byte {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal(ibRead(t, "web-verified", "envelope.json"), &env); err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString([]byte(payload))
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A member name encoding/json would match case-insensitively is not the member
// the Python reader reads, so both readers refuse it rather than judge two
// different records.
func TestIdentityBindingPayloadMembersAreReadByExactName(t *testing.T) {
	cases := []struct{ payload, want string }{
		{`{"SIGNEDAT":"2026-03-10T12:00:00Z","subject":{"id":"did:web:agents.example.com:alice"}}`, "signedAt <nil> is not an RFC 3339 instant"},
		{`{"signedAt":"2026-03-10T12:00:00Z","Subject":{"id":"did:web:agents.example.com:alice"}}`, "subject is not a JSON object"},
		{`{"signedAt":"2026-03-10T12:00:00Z","subject":{"ID":"did:web:agents.example.com:alice"}}`, "subject.id is not a string"},
		{`{"signedAt":"2026-03-10t12:00:00Z","subject":{"id":"did:web:agents.example.com:alice"}}`, "is not an RFC 3339 instant"},
		{`{"signedAt":"2026-03-10T12:00:00Z","subject":{"id":5}}`, "subject.id is not a string"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			dir := ibStage(t, "web-verified", "envelope.json", ibPayload(t, tc.payload))
			if got := scDerived(t, dir, "web-verified"); !strings.Contains(got, tc.want) {
				t.Fatalf("want a finding containing %q, got %q", tc.want, got)
			}
		})
	}
}

// A declared check status the reader does not derive is a finding, so the
// corpus pins every check and not only the headline decision.
func TestIdentityBindingDeclaredCheckStatusIsHeldToTheReader(t *testing.T) {
	copied := filepath.Join(t.TempDir(), ibDir)
	copyTree(t, corpusPath(ibDir), copied)
	path := filepath.Join(copied, corpusreaders.ManifestName)
	raw, err := os.ReadFile(path) // #nosec G304 -- a test reading its own copy
	if err != nil {
		t.Fatal(err)
	}
	damaged := strings.Replace(string(raw), `"resolution": "unavailable"`, `"resolution": "verified"`, 1)
	if damaged == string(raw) {
		t.Fatal("the manifest carries no unavailable resolution to damage")
	}
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := corpusreaders.Judge(copied)
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	found := false
	for _, m := range result.Members {
		for _, f := range m.Findings {
			found = found || strings.Contains(f, "derived check resolution unavailable")
		}
	}
	if !found {
		t.Fatalf("want a check-status finding, got %v", result.Members)
	}
}
