package corpusreaders

import (
	"crypto/ed25519"
	"crypto/sha1" // #nosec G505 -- git names a blob by SHA-1; the reader recomputes that name, it does not rely on SHA-1 for integrity
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

func init() { register(modelPreservation{}) }

// modelPreservation judges corpora/vectors-model-preservation/. Each member is one signed
// record and the verifier's inputs. A reference record is an in-toto Statement v1 carrying
// the OpenSSF model-signing v1.0 predicate, signed in a DSSE envelope by the endpoint that
// fetched the model, and is checked against the files of a copy someone else kept. A swap
// record names the old model, the new model as its subject, the test set and the verdict,
// signed by whoever made the swap. The reader applies the checks the Python reader applies,
// in the same order, and names the first one that fails:
//
//  1. a signature names a trusted keyid: rejected / signer_not_trusted;
//  2. it verifies over the DSSE pre-authentication encoding: rejected / signature_invalid;
//  3. the payload type, statement type and predicate type are the ones the case asks
//     about: rejected / unexpected_predicate_type.
//
// Reference: the subject digest is the SHA-256 over the resource digests
// (root_digest_inconsistent); the record predates a withdrawal the case names
// (not_established / record_after_withdrawal); the copy's file set equals the record's
// (mismatch / file_missing, file_not_in_record); every file has its recorded digest,
// rebuilding the large-file pointer for a git-lfs-pointer resource (file_digest_mismatch).
//
// Swap: the signer is the swapper (signer_not_swapper); the old model is named by a
// digest or by a service and date (not_established / old_model_not_identified); the test
// set is the required one (mismatch / test_set_not_required); the deployed model is the
// subject (mismatch / deployed_model_not_swapped_in); the verdict is pass (failed /
// swap_failed_test). A passing swap whose old model has no digest is verified with
// swap_passed_old_model_unproven; an old model whose digest carries no SHA-256 of
// 64 lowercase hex digits counts as having none, and an empty service or date names
// nothing. A record missing a member these checks read is rejected / malformed_record,
// and so is a statement with other than one subject, and a reference record that lists no
// file, lists a file name twice, or lacks a fetch member with its source, revision and an
// RFC 3339 fetch time. The fetch and withdrawal times are compared as instants.
//
// Bill of materials: the record is of the model and version named, matching the
// identifier against fetch.source or that URL's path and the version against
// fetch.revision, never the informative subject name (not_established /
// record_not_for_bom_model); an unknown hash is completed (bom_hash_completed_from_record);
// a stated hash under an algorithm other than SHA-256 is not comparable (not_established /
// bom_hash_algorithm_not_comparable); a stated SHA-256 (sha-256 or sha256) must be the
// subject digest or one recorded file's digest (bom_hash_matches_record), otherwise
// mismatch / bom_hash_mismatch.
type modelPreservation struct{}

func (modelPreservation) Suite() string { return "model-preservation/v1" }

const (
	mpPayloadType   = "application/vnd.in-toto+json"
	mpStatementType = "https://in-toto.io/Statement/v1"
	mpReference     = "https://model_signing/signature/v1.0"
	mpSwap          = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/model-swap"
	mpPointer       = "git-lfs-pointer"
	// mpCompletedHashOf says what a completed bill-of-materials hash is: the model-signing
	// subject digest, not the SHA-256 of any one file.
	mpCompletedHashOf = "model-signing-v1.0-subject-digest"
)

// mpInstant is an RFC 3339 instant with an explicit offset and at most six fraction
// digits, the form both reference readers accept.
var mpInstant = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$`)

func mpParseInstant(value string) (time.Time, bool) {
	if !mpInstant.MatchString(value) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	return t, err == nil
}

type mpVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Retained struct {
		PredicateType        string            `json:"predicateType"`
		RootDigestConsistent *bool             `json:"rootDigestConsistent"`
		CompletedHash        map[string]string `json:"completedHash"`
	} `json:"retained"`
}

type mpTrusted struct {
	Key   string `json:"key"`
	KeyID string `json:"keyid"`
	Party string `json:"party"`
}

type mpCase struct {
	Kind            string            `json:"kind"`
	Record          string            `json:"record"`
	Trusted         []mpTrusted       `json:"trusted"`
	Copy            map[string]string `json:"copy"`
	WithdrawnAt     *string           `json:"withdrawnAt"`
	RequiredTestSet map[string]string `json:"requiredTestSet"`
	Deployed        map[string]string `json:"deployed"`
	BOM             string            `json:"bom"`
}

type mpEnvelope struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

type mpResource struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
	Name      string `json:"name"`
}

type mpStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Digest map[string]string `json:"digest"`
		Name   string            `json:"name"`
	} `json:"subject"`
	Predicate struct {
		Resources []mpResource `json:"resources"`
		Fetch     *struct {
			FetchedAt string `json:"fetchedAt"`
			Revision  string `json:"revision"`
			Source    string `json:"source"`
		} `json:"fetch"`
		Swapper  string         `json:"swapper"`
		OldModel map[string]any `json:"oldModel"`
		TestSet  *struct {
			Digest map[string]string `json:"digest"`
		} `json:"testSet"`
		Verdict string `json:"verdict"`
	} `json:"predicate"`
}

func (modelPreservation) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v mpVector
		if err := json.Unmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = mpJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func mpJudgeMember(caseDir string, v mpVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	var c mpCase
	if err := scReadJSON(caseDir, "case.json", &c); err != nil {
		return append(findings, err.Error())
	}
	var env mpEnvelope
	if err := scReadJSON(caseDir, c.Record, &env); err != nil {
		return append(findings, err.Error())
	}
	got := mpDecide(caseDir, c, env)
	if got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	var st mpStatement
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || strictUnmarshal(payload, &st) != nil {
		return append(findings, "the record's payload does not decode")
	}
	if st.PredicateType != v.Retained.PredicateType {
		findings = append(findings, "the predicate type is not the one the manifest declares")
	}
	if st.PredicateType == mpReference {
		consistent := len(st.Subject) == 1 && st.Subject[0].Digest["sha256"] == mpRootDigest(st.Predicate.Resources)
		if v.Retained.RootDigestConsistent == nil || *v.Retained.RootDigestConsistent != consistent {
			findings = append(findings, fmt.Sprintf("root digest consistent %t, which the manifest does not declare", consistent))
		}
	}
	if c.Kind == "bom" && len(st.Subject) == 1 {
		var completed map[string]string
		if got.Reason == "bom_hash_completed_from_record" {
			completed = map[string]string{
				"hashAlgorithm": "sha-256",
				"hashOf":        mpCompletedHashOf,
				"hashValue":     st.Subject[0].Digest["sha256"],
			}
		}
		if !mpSameDigest(completed, v.Retained.CompletedHash) {
			findings = append(findings, "the completed model hash is not the one the manifest declares")
		}
	}
	return findings
}

func mpRootDigest(resources []mpResource) string {
	h := sha256.New()
	for _, r := range resources {
		raw, err := hex.DecodeString(r.Digest)
		if err != nil {
			return ""
		}
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func mpPointerID(data []byte) string {
	sum := sha256.Sum256(data)
	pointer := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n",
		hex.EncodeToString(sum[:]), len(data))
	h := sha1.New() // #nosec G401 -- the git blob name of the pointer, see the import
	fmt.Fprintf(h, "blob %d\x00%s", len(pointer), pointer)
	return hex.EncodeToString(h.Sum(nil))
}

func mpPAE(payloadType string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(body), body))
}

func mpDecide(caseDir string, c mpCase, env mpEnvelope) scDecision {
	malformed := scDecision{"rejected", "malformed_record"}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return malformed
	}
	signer, named := mpSigner(c, env, payload)
	if signer == nil {
		if named {
			return scDecision{"rejected", "signature_invalid"}
		}
		return scDecision{"rejected", "signer_not_trusted"}
	}
	var st mpStatement
	if strictUnmarshal(payload, &st) != nil {
		return malformed
	}
	want := map[string]string{"reference": mpReference, "swap": mpSwap, "bom": mpReference}[c.Kind]
	if env.PayloadType != mpPayloadType || st.Type != mpStatementType || st.PredicateType != want {
		return scDecision{"rejected", "unexpected_predicate_type"}
	}
	if !mpReadable(c, st) {
		return malformed
	}
	if c.Kind == "reference" {
		return mpReferenceDecide(caseDir, c, st)
	}
	if c.Kind == "bom" {
		return mpBomDecide(caseDir, c, st)
	}
	return mpSwapDecide(c, st, *signer)
}

// mpSigner returns the trusted key whose signature holds over the payload, or nil, and
// whether any signature names a trusted key at all.
func mpSigner(c mpCase, env mpEnvelope, payload []byte) (*mpTrusted, bool) {
	trusted := map[string]mpTrusted{}
	for _, t := range c.Trusted {
		trusted[t.KeyID] = t
	}
	named := false
	for _, s := range env.Signatures {
		t, ok := trusted[s.KeyID]
		if !ok {
			continue
		}
		named = true
		key, kerr := hex.DecodeString(t.Key)
		sig, serr := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if kerr == nil && serr == nil && len(key) == ed25519.PublicKeySize &&
			ed25519.Verify(ed25519.PublicKey(key), mpPAE(env.PayloadType, payload), sig) {
			return &t, true
		}
	}
	return nil, named
}

// mpReadable reports whether a statement of the expected type has one subject, a
// withdrawal time that parses where the case gives one, and, outside a swap, the
// members of a reference record.
func mpReadable(c mpCase, st mpStatement) bool {
	if len(st.Subject) != 1 {
		return false
	}
	if c.WithdrawnAt != nil {
		if _, ok := mpParseInstant(*c.WithdrawnAt); !ok {
			return false
		}
	}
	return c.Kind == "swap" || mpShaped(st)
}

// mpShaped reports whether a reference record lists at least one file, names each file
// once and carries a fetch member with its source, revision and an RFC 3339 fetch time.
func mpShaped(st mpStatement) bool {
	res, fetch := st.Predicate.Resources, st.Predicate.Fetch
	if len(res) == 0 || fetch == nil || fetch.Source == "" || fetch.Revision == "" {
		return false
	}
	if _, ok := mpParseInstant(fetch.FetchedAt); !ok {
		return false
	}
	seen := map[string]bool{}
	for _, r := range res {
		if seen[r.Name] {
			return false
		}
		seen[r.Name] = true
	}
	return true
}

func mpReferenceDecide(caseDir string, c mpCase, st mpStatement) scDecision {
	res := st.Predicate.Resources
	if st.Subject[0].Digest["sha256"] != mpRootDigest(res) {
		return scDecision{"rejected", "root_digest_inconsistent"}
	}
	if c.WithdrawnAt != nil {
		fetched, _ := mpParseInstant(st.Predicate.Fetch.FetchedAt)
		withdrawn, _ := mpParseInstant(*c.WithdrawnAt)
		if !fetched.Before(withdrawn) {
			return scDecision{"not_established", "record_after_withdrawal"}
		}
	}
	recorded := map[string]mpResource{}
	names := make([]string, 0, len(res))
	for _, r := range res {
		recorded[r.Name] = r
		names = append(names, r.Name)
	}
	for name := range recorded {
		if _, ok := c.Copy[name]; !ok {
			return scDecision{"mismatch", "file_missing"}
		}
	}
	for name := range c.Copy {
		if _, ok := recorded[name]; !ok {
			return scDecision{"mismatch", "file_not_in_record"}
		}
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := readIn(caseDir, c.Copy[name])
		if err != nil {
			return scDecision{"mismatch", "file_missing"}
		}
		got := sha(data)
		if recorded[name].Algorithm == mpPointer {
			got = mpPointerID(data)
		}
		if got != recorded[name].Digest {
			return scDecision{"mismatch", "file_digest_mismatch"}
		}
	}
	return scDecision{"verified", "copy_matches_record"}
}

// mpBomDecide fills in a bill of materials' model hash from a reference record of
// the model and version it names: a hash marked unknown is completed with the
// record's subject digest, and a stated hash must be that digest.
func mpBomDecide(caseDir string, c mpCase, st mpStatement) scDecision {
	res := st.Predicate.Resources
	digest := st.Subject[0].Digest["sha256"]
	if digest != mpRootDigest(res) {
		return scDecision{"rejected", "root_digest_inconsistent"}
	}
	var bom struct {
		Model *struct {
			HashAlgorithm string `json:"hashAlgorithm"`
			HashValue     string `json:"hashValue"`
			Identifier    string `json:"identifier"`
			Version       string `json:"version"`
		} `json:"model"`
	}
	if scReadJSON(caseDir, c.BOM, &bom) != nil || bom.Model == nil {
		return scDecision{"rejected", "malformed_record"}
	}
	m := bom.Model
	if !mpNamesModel(st.Predicate.Fetch.Source, m.Identifier) || st.Predicate.Fetch.Revision != m.Version {
		return scDecision{"not_established", "record_not_for_bom_model"}
	}
	if m.HashValue == "unknown" {
		return scDecision{"verified", "bom_hash_completed_from_record"}
	}
	if m.HashAlgorithm != "sha-256" && m.HashAlgorithm != "sha256" {
		return scDecision{"not_established", "bom_hash_algorithm_not_comparable"}
	}
	if m.HashValue == digest {
		return scDecision{"verified", "bom_hash_matches_record"}
	}
	for _, r := range res {
		if r.Algorithm == "sha256" && r.Digest == m.HashValue {
			return scDecision{"verified", "bom_hash_matches_record"}
		}
	}
	return scDecision{"mismatch", "bom_hash_mismatch"}
}

// mpNamesModel reports whether a bill of materials' identifier names the model the
// endpoint fetched: the fetch source itself, or that URL's path on the hub.
func mpNamesModel(source, identifier string) bool {
	if identifier == source {
		return true
	}
	u, err := url.Parse(source)
	return err == nil && strings.TrimLeft(u.EscapedPath(), "/") == identifier
}

// mpSHA256 is a SHA-256 as an in-toto digest set carries it.
var mpSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// mpHasDigest reports whether the old model is named by a SHA-256 digest; an empty digest,
// an empty string and a marker such as unknown name nothing.
func mpHasDigest(old map[string]any) bool {
	digest, ok := old["digest"].(map[string]any)
	if !ok {
		return false
	}
	value, ok := digest["sha256"].(string)
	return ok && mpSHA256.MatchString(value)
}

func mpSwapDecide(c mpCase, st mpStatement, signer mpTrusted) scDecision {
	p := st.Predicate
	if p.TestSet == nil || p.OldModel == nil {
		return scDecision{"rejected", "malformed_record"}
	}
	if signer.Party != p.Swapper {
		return scDecision{"rejected", "signer_not_swapper"}
	}
	hasDigest := mpHasDigest(p.OldModel)
	service, _ := p.OldModel["service"].(string)
	date, _ := p.OldModel["observedOn"].(string)
	if !hasDigest && (service == "" || date == "") {
		return scDecision{"not_established", "old_model_not_identified"}
	}
	if !mpSameDigest(p.TestSet.Digest, c.RequiredTestSet) {
		return scDecision{"mismatch", "test_set_not_required"}
	}
	if !mpSameDigest(st.Subject[0].Digest, c.Deployed) {
		return scDecision{"mismatch", "deployed_model_not_swapped_in"}
	}
	if p.Verdict != "pass" {
		return scDecision{"failed", "swap_failed_test"}
	}
	if !hasDigest {
		return scDecision{"verified", "swap_passed_old_model_unproven"}
	}
	return scDecision{"verified", "swap_passed"}
}

func mpSameDigest(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
