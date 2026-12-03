package corpusreaders

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

func init() { register(identityBinding{}) }

// identityBinding judges corpora/vectors-identity-binding/. Each member is a DSSE
// envelope over an agent record whose subject is a did:web or did:wba DID, and
// the resolution fixtures (version histories of DID documents) for the DIDs it
// names. The reader derives each member's decision with the checks the Python
// reader applies, in the same order, and gives each check one of the five
// check statuses (verified, failed, not_checked, unavailable, not_supported):
//
//  1. did_syntax: the subject and signer DIDs are well formed (failed:
//     did_malformed);
//  2. signer_is_subject: the signer DID is the subject (failed:
//     signer_not_subject);
//  3. resolution: a resolution fixture exists for it (unavailable:
//     did_unresolvable);
//  4. signing_time: the case states provenAt, the earliest time the verifier
//     can prove the record existed (unavailable: signing_time_unproven), and
//     signedAt is not later than it (failed: signed_after_proven);
//  5. history_observed: the resolution fixture states observedAt, the last time
//     its resolver read the current document, and it is not earlier than
//     provenAt (unavailable: history_unobserved; a change after the last
//     observation, such as a did:web domain passing to another registrant, is
//     absent from the history);
//  6. binding_fingerprint: a did:wba path DID's e1_ segment is the RFC 7638
//     thumbprint of an Ed25519 Multikey under authentication (failed:
//     binding_fingerprint_mismatch);
//  7. key_held: every version in effect from signing through provenAt still
//     authorises keyid, gives it the same key material as the version in
//     effect at signing (compared as decoded bytes, so re-encoding one key is
//     no change, and a key refused at decode is no material), and is not
//     deactivated, where a version at or before signing authorised it (failed:
//     key_rotated_out; signedAt is the signer's word, so a key dropped or
//     replaced before provenAt cannot be told from a backdated signature, and
//     a record naming a key first published after its signedAt is provably
//     misdated; without provenAt a pass is not_checked);
//  8. key_authorized: the version in effect at signing lists keyid under
//     authentication or assertionMethod (failed: key_not_authorized); the id
//     is this check's question, continuity of the material is check 7's;
//  9. signature: the DSSE signature verifies under the key keyid names in the
//     newest version that names it and took effect no later than provenAt (any
//     version without provenAt); a version after the proof is never read, and
//     an older version's key is never read in place of a newer version's absent
//     or malformed one (failed: signature_invalid).
//
// Checks 5 to 9 read the DID document and are not_checked without a
// resolution fixture; every other check runs on what the inputs allow, so a
// check that cannot run never hides a refutation. Any failed check gives
// rejected with the first failed reason; otherwise any unavailable check gives
// not_established with the first such reason; otherwise verified/subject_bound.
//
// Four rules are shared with the Python reader and held by data both rails read
// (testdata/reader-byte-probes.json): an instant is the one profile ibInstant
// states; a public key is accepted only when canonical and not of small order
// (ed25519KeyAcceptable), applied where it is decoded; a resolution's versions
// are ordered by updated as instants, and two at one instant are invalid input;
// and a DID document defining one verification-method id twice is invalid
// input. Every file is read as a regular file only (readIn), so a FIFO or a
// device at an optional name is not there and at a required one is invalid.
//
// The reader also recomputes each member's declared signatureVerifies, because
// the corpus's claim is that several rejected records carry a good signature,
// and each member's declared check statuses.
type identityBinding struct{}

func (identityBinding) Suite() string { return "agent-did-identity-binding/v1" }

type ibVector struct {
	ID                string            `json:"id"`
	Path              string            `json:"path"`
	Files             map[string]string `json:"files"`
	Expected          scDecision        `json:"expected"`
	SignatureVerifies bool              `json:"signatureVerifies"`
	Checks            map[string]string `json:"checks"`
}

type ibVersion struct {
	doc     map[string]any
	meta    map[string]any
	updated time.Time
}

type ibCase struct {
	envelope map[string]any
	payload  []byte
	sig      string
	payType  string
	subject  string
	signedAt time.Time
	provenAt *time.Time // nil when the case states none
	// observedAt is when the fixture's resolver last read the current document;
	// nil when the fixture states none.
	observedAt *time.Time
	keyID      string
	signer     string
	versions   []ibVersion // nil when the signer DID has no resolution fixture
}

// ibCheck is one check: its name, the reason it gives when it fails and the
// reason it gives when it is unavailable ("" where that status cannot occur).
type ibCheck struct{ name, failed, unavailable string }

// ibChecks is the order of the contract, the same as the Python reader's CHECKS.
var ibChecks = []ibCheck{
	{"did_syntax", "did_malformed", ""},
	{"signer_is_subject", "signer_not_subject", ""},
	{"resolution", "", "did_unresolvable"},
	{"signing_time", "signed_after_proven", "signing_time_unproven"},
	{"history_observed", "", "history_unobserved"},
	{"binding_fingerprint", "binding_fingerprint_mismatch", ""},
	{"key_held", "key_rotated_out", ""},
	{"key_authorized", "key_not_authorized", ""},
	{"signature", "signature_invalid", ""},
}

const (
	ibVerified    = "verified"
	ibFailed      = "failed"
	ibNotChecked  = "not_checked"
	ibUnavailable = "unavailable"
)

const (
	ibHost    = `(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:%3A[0-9]{1,5})?`
	ibSegment = `[A-Za-z0-9._-]+`
	ibB58     = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

var (
	ibDIDWeb = regexp.MustCompile(`^did:web:` + ibHost + `(?::` + ibSegment + `)*$`)
	ibDIDWBA = regexp.MustCompile(`^did:wba:` + ibHost + `(?:(?::` + ibSegment + `)*:e1_[A-Za-z0-9_-]{43})?$`)
	// ibInstant is the one RFC 3339 profile both readers accept: a full date, T,
	// a time with seconds, an optional fraction of up to six digits and Z or a
	// numeric offset whose hours are 00 to 23 and minutes 00 to 59. time.Parse
	// alone also reads year 0000, which Python's datetime cannot hold. The
	// Python reader compiles the same string (identitybinding.INSTANT_PATTERN),
	// and testdata/reader-byte-probes.json states it, so the two cannot drift.
	ibInstant = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`)
)

func ibWellFormed(did string) bool { return ibDIDWeb.MatchString(did) || ibDIDWBA.MatchString(did) }

// ibParseInstant parses one instant in the shared profile, or names why not.
func ibParseInstant(value any, what string) (time.Time, error) {
	text, ok := value.(string)
	if !ok || !ibInstant.MatchString(text) {
		return time.Time{}, fmt.Errorf("%s %v is not an RFC 3339 instant", what, value)
	}
	parsed, err := time.Parse(time.RFC3339, text)
	if err != nil || parsed.Year() < 1 {
		return time.Time{}, fmt.Errorf("%s %q is not an RFC 3339 instant", what, text)
	}
	return parsed, nil
}

// ibContract is the external-verifier contract the manifest states: the exit
// codes of evaluation_claim.verification_decision (accepted, rejected,
// indeterminate) for verified, rejected and not_established.
const ibContract = "verifier case.json --json; exit 0 verified, 1 rejected, " +
	"2 not_established, 2 invalid input with no decision"

func (identityBinding) Judge(dir string, raw []byte) (*Result, error) {
	var manifest struct {
		scManifest
		VerifierContract string `json:"verifierContract"`
	}
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	if manifest.VerifierContract != ibContract {
		result.Findings = append(result.Findings, fmt.Sprintf(
			"the manifest states the verifier contract %q, the reader holds %q",
			manifest.VerifierContract, ibContract))
	}
	for _, entry := range manifest.Vectors {
		var v ibVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = ibJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest.scManifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func ibJudgeMember(caseDir string, v ibVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	c, err := ibLoad(caseDir)
	if err != nil {
		return append(findings, err.Error())
	}
	if got := c.signatureVerifies(); got != v.SignatureVerifies {
		findings = append(findings, fmt.Sprintf(
			"the signature verifies: %t, the manifest declares %t", got, v.SignatureVerifies))
	}
	statuses := c.statuses()
	if got := ibDecide(statuses); got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	for _, check := range ibChecks {
		if statuses[check.name] != v.Checks[check.name] {
			findings = append(findings, fmt.Sprintf("derived check %s %s, the manifest declares %q",
				check.name, statuses[check.name], v.Checks[check.name]))
		}
	}
	if len(v.Checks) != len(ibChecks) {
		findings = append(findings, fmt.Sprintf("the manifest declares %d checks, the reader runs %d",
			len(v.Checks), len(ibChecks)))
	}
	return findings
}

// ibFileName refuses a name that is not a bare file inside the case directory.
func ibFileName(value any, what string) (string, error) {
	name, ok := value.(string)
	if !ok || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return "", fmt.Errorf("%s %v is not a file name inside the case directory", what, value)
	}
	return name, nil
}

// ibObject reads one JSON object with every member under its exact name.
// encoding/json matches a struct field case-insensitively, so a record whose
// payload spelled SIGNEDAT would be read here and refused by the Python reader;
// a map keeps the member names as written.
func ibObject(value any, what string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a JSON object", what)
	}
	return object, nil
}

func ibString(value any, what string) (string, error) {
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%s is not a string", what)
	}
	return text, nil
}

// ibReadObject reads one JSON object under the two-rail byte profile
// (decodeProfiled), the rule the Python reader reads with, so the two refuse
// the same bytes.
func ibReadObject(caseDir, name string) (map[string]any, error) {
	body, err := readIn(caseDir, name)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", name, err)
	}
	value, err := decodeProfiled(body)
	if err != nil {
		return nil, fmt.Errorf("%s does not parse: %w", name, err)
	}
	return ibObject(value, name)
}

func ibLoad(caseDir string) (*ibCase, error) {
	file, err := ibReadObject(caseDir, "case.json")
	if err != nil {
		return nil, err
	}
	envName, err := ibFileName(file["envelope"], "envelope")
	if err != nil {
		return nil, err
	}
	c := &ibCase{}
	if c.envelope, err = ibReadObject(caseDir, envName); err != nil {
		return nil, err
	}
	if err := c.loadEnvelope(); err != nil {
		return nil, err
	}
	if raw, ok := file["provenAt"]; ok {
		proven, err := ibParseInstant(raw, "provenAt")
		if err != nil {
			return nil, err
		}
		c.provenAt = &proven
	}
	resolutions := map[string]any{}
	if raw, ok := file["resolutions"]; ok {
		if resolutions, err = ibObject(raw, "resolutions"); err != nil {
			return nil, err
		}
	}
	raw, ok := resolutions[c.signer]
	if !ok {
		return c, nil
	}
	name, err := ibFileName(raw, "resolution")
	if err != nil {
		return nil, err
	}
	if !existsIn(caseDir, name) {
		return c, nil
	}
	return c, c.loadResolution(caseDir, name)
}

func (c *ibCase) loadEnvelope() error {
	signatures, ok := c.envelope["signatures"].([]any)
	if !ok || len(signatures) == 0 {
		return fmt.Errorf("the envelope carries no signature")
	}
	first, err := ibObject(signatures[0], "the first signature")
	if err != nil {
		return err
	}
	text, err := ibString(c.envelope["payload"], "payload")
	if err != nil {
		return err
	}
	if c.payload, err = decodeCanonical(base64.StdEncoding, text); err != nil {
		return fmt.Errorf("the payload is not base64: %w", err)
	}
	if c.payType, err = ibString(c.envelope["payloadType"], "payloadType"); err != nil {
		return err
	}
	if c.sig, err = ibString(first["sig"], "sig"); err != nil {
		return err
	}
	value, err := decodeProfiled(c.payload)
	if err != nil {
		return fmt.Errorf("the payload does not parse: %w", err)
	}
	record, err := ibObject(value, "the payload")
	if err != nil {
		return err
	}
	subject, err := ibObject(record["subject"], "subject")
	if err != nil {
		return err
	}
	if c.subject, err = ibString(subject["id"], "subject.id"); err != nil {
		return err
	}
	if c.signedAt, err = ibParseInstant(record["signedAt"], "signedAt"); err != nil {
		return err
	}
	if c.keyID, err = ibString(first["keyid"], "keyid"); err != nil {
		return err
	}
	c.signer, _, _ = strings.Cut(c.keyID, "#")
	return nil
}

func (c *ibCase) loadResolution(caseDir, name string) error {
	resolution, err := ibReadObject(caseDir, name)
	if err != nil {
		return err
	}
	raw, ok := resolution["versions"].([]any)
	if !ok {
		return fmt.Errorf("%s: versions is not a list", name)
	}
	c.versions = make([]ibVersion, 0, len(raw))
	for i, entry := range raw {
		what := fmt.Sprintf("%s: version %d", name, i)
		version, err := ibObject(entry, what)
		if err != nil {
			return err
		}
		v := ibVersion{}
		if v.doc, err = ibObject(version["didDocument"], what+" didDocument"); err != nil {
			return err
		}
		if v.meta, err = ibObject(version["didDocumentMetadata"], what+" didDocumentMetadata"); err != nil {
			return err
		}
		if err := ibMethodsDefinedOnce(v.doc, what+" didDocument"); err != nil {
			return err
		}
		if v.updated, err = ibParseInstant(v.meta["updated"], name+": updated"); err != nil {
			return err
		}
		c.versions = append(c.versions, v)
	}
	// A history is a set of dated versions; the order a resolver lists them in
	// is not evidence. Ordered by updated as instants, two versions at one
	// instant (one time written in two offsets is one instant) are invalid.
	slices.SortStableFunc(c.versions, func(a, b ibVersion) int { return a.updated.Compare(b.updated) })
	for i := 1; i < len(c.versions); i++ {
		if c.versions[i].updated.Equal(c.versions[i-1].updated) {
			return fmt.Errorf("%s: two versions take effect at one instant %s",
				name, c.versions[i].updated.UTC().Format(time.RFC3339Nano))
		}
	}
	if observed, ok := resolution["observedAt"]; ok {
		at, err := ibParseInstant(observed, name+": observedAt")
		if err != nil {
			return err
		}
		c.observedAt = &at
	}
	return nil
}

func ibHolds(fails bool) string {
	if fails {
		return ibFailed
	}
	return ibVerified
}

// statuses gives every check its status, by name.
func (c *ibCase) statuses() map[string]string {
	resolved := c.versions != nil
	out := map[string]string{
		"did_syntax":        ibHolds(!ibWellFormed(c.subject) || !ibWellFormed(c.signer)),
		"signer_is_subject": ibHolds(c.signer != c.subject),
		"resolution":        ibUnavailable,
		"signing_time":      ibUnavailable,
	}
	if resolved {
		out["resolution"] = ibVerified
	}
	if c.provenAt != nil {
		out["signing_time"] = ibHolds(c.signedAt.After(*c.provenAt))
	}
	if !resolved {
		for _, name := range []string{"history_observed", "binding_fingerprint", "key_held", "key_authorized", "signature"} {
			out[name] = ibNotChecked
		}
		return out
	}
	switch {
	case c.provenAt == nil:
		out["history_observed"] = ibNotChecked
	case c.observedAt == nil || c.observedAt.Before(*c.provenAt):
		out["history_observed"] = ibUnavailable
	default:
		out["history_observed"] = ibVerified
	}
	out["binding_fingerprint"] = ibHolds(c.fingerprintMismatch())
	switch {
	case c.rotatedOut():
		out["key_held"] = ibFailed
	case c.provenAt == nil:
		out["key_held"] = ibNotChecked
	default:
		out["key_held"] = ibVerified
	}
	v := c.inEffect()
	out["key_authorized"] = ibHolds(v == nil || !ibAuthorised(v.doc, c.keyID))
	out["signature"] = ibHolds(!c.signatureVerifies())
	return out
}

// ibDecide applies the order rule: the first failed check rejects, else the
// first unavailable check leaves the binding not established.
func ibDecide(statuses map[string]string) scDecision {
	for _, check := range ibChecks {
		if statuses[check.name] == ibFailed {
			return scDecision{"rejected", check.failed}
		}
	}
	for _, check := range ibChecks {
		if statuses[check.name] == ibUnavailable {
			return scDecision{"not_established", check.unavailable}
		}
	}
	return scDecision{"verified", "subject_bound"}
}

// reached is every version updated at or before the signing time, oldest first.
func (c *ibCase) reached() []ibVersion {
	var out []ibVersion
	for _, v := range c.versions {
		if !v.updated.After(c.signedAt) {
			out = append(out, v)
		}
	}
	return out
}

func (c *ibCase) inEffect() *ibVersion {
	reached := c.reached()
	if len(reached) == 0 {
		return nil
	}
	return &reached[len(reached)-1]
}

func (c *ibCase) fingerprintMismatch() bool {
	v := c.inEffect()
	if !strings.HasPrefix(c.signer, "did:wba:") || !strings.Contains(c.signer, ":e1_") || v == nil {
		return false
	}
	segment := c.signer[strings.LastIndex(c.signer, ":")+1:]
	methods := ibMethods(v.doc)
	for _, ref := range ibRefs(v.doc, "authentication") {
		method := methods[ref]
		if method == nil || method["type"] != "Multikey" {
			continue
		}
		if key := ibPublicKey(method); key != nil && segment == "e1_"+ibThumbprint(key) {
			return false
		}
	}
	return true
}

func ibDeactivated(v ibVersion) bool {
	return v.doc["deactivated"] == true || v.meta["deactivated"] == true
}

// ibMaterial is the key material a version gives keyID, decoded under the key
// rule; nil when the version names no such method, or its key is absent,
// malformed or refused.
func ibMaterial(v ibVersion, keyID string) ed25519.PublicKey {
	if method := ibMethods(v.doc)[keyID]; method != nil {
		return ibPublicKey(method)
	}
	return nil
}

func (c *ibCase) rotatedOut() bool {
	v := c.inEffect()
	if v == nil {
		return false
	}
	ever := false
	for _, earlier := range c.reached() {
		ever = ever || ibAuthorised(earlier.doc, c.keyID)
	}
	if !ever {
		return false
	}
	material := ibMaterial(*v, c.keyID)
	for _, held := range append([]ibVersion{*v}, c.untilProven()...) {
		if ibDeactivated(held) || !ibAuthorised(held.doc, c.keyID) ||
			!bytes.Equal(ibMaterial(held, c.keyID), material) {
			return true
		}
	}
	return false
}

// untilProven is every version that took effect after signing and no later than provenAt.
func (c *ibCase) untilProven() []ibVersion {
	var out []ibVersion
	if c.provenAt == nil {
		return out
	}
	for _, v := range c.versions {
		if v.updated.After(c.signedAt) && !v.updated.After(*c.provenAt) {
			out = append(out, v)
		}
	}
	return out
}

// signingMethod is the verification method keyid names in the newest version
// that names it and took effect no later than provenAt (any version when the
// case states no provenAt). A version after provenAt is an event after the
// proof, which this corpus does not decide on. The newest such version is the
// answer even when its key material is absent or malformed: an older version's
// key is never read in its place.
func (c *ibCase) signingMethod() map[string]any {
	for i := len(c.versions) - 1; i >= 0; i-- {
		v := c.versions[i]
		if c.provenAt != nil && v.updated.After(*c.provenAt) {
			continue
		}
		if method := ibMethods(v.doc)[c.keyID]; method != nil {
			return method
		}
	}
	return nil
}

// signatureVerifies reports whether the DSSE signature verifies under the key
// of signingMethod.
func (c *ibCase) signatureVerifies() bool {
	var key ed25519.PublicKey
	if method := c.signingMethod(); method != nil {
		key = ibPublicKey(method)
	}
	sig, err := decodeCanonical(base64.StdEncoding, c.sig)
	if key == nil || err != nil {
		return false
	}
	pae := fmt.Sprintf("DSSEv1 %d %s %d ", len(c.payType), c.payType, len(c.payload))
	return ed25519.Verify(key, append([]byte(pae), c.payload...), sig)
}

func ibAbsolute(doc map[string]any, ref string) string {
	if strings.HasPrefix(ref, "#") {
		id, _ := doc["id"].(string)
		return id + ref
	}
	return ref
}

// ibRef is the id an entry names: a string reference or an embedded method's
// string id; anything else names nothing.
func ibRef(entry any) (string, bool) {
	if ref, ok := entry.(string); ok {
		return ref, true
	}
	if method, ok := entry.(map[string]any); ok {
		ref, ok := method["id"].(string)
		return ref, ok
	}
	return "", false
}

// ibRefs lists the absolute ids a verification relationship names, whether as
// a string reference or an embedded method.
func ibRefs(doc map[string]any, relationship string) []string {
	entries, _ := doc[relationship].([]any)
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if ref, ok := ibRef(entry); ok {
			out = append(out, ibAbsolute(doc, ref))
		}
	}
	return out
}

// ibMethodsDefinedOnce refuses a document that defines one verification-method
// id twice, across verificationMethod and the methods embedded in
// authentication and assertionMethod: which definition counts would be decided
// by position.
func ibMethodsDefinedOnce(doc map[string]any, what string) error {
	seen := map[string]bool{}
	for _, relationship := range []string{"verificationMethod", "authentication", "assertionMethod"} {
		entries, _ := doc[relationship].([]any)
		for _, entry := range entries {
			_, isMethod := entry.(map[string]any)
			if id, ok := ibRef(entry); ok && isMethod {
				full := ibAbsolute(doc, id)
				if seen[full] {
					return fmt.Errorf("%s defines the method %s twice", what, full)
				}
				seen[full] = true
			}
		}
	}
	return nil
}

func ibMethods(doc map[string]any) map[string]map[string]any {
	found := map[string]map[string]any{}
	for _, relationship := range []string{"verificationMethod", "authentication", "assertionMethod"} {
		entries, _ := doc[relationship].([]any)
		for _, entry := range entries {
			method, isMethod := entry.(map[string]any)
			if id, ok := ibRef(entry); ok && isMethod {
				found[ibAbsolute(doc, id)] = method
			}
		}
	}
	return found
}

func ibAuthorised(doc map[string]any, keyID string) bool {
	for _, relationship := range []string{"authentication", "assertionMethod"} {
		for _, ref := range ibRefs(doc, relationship) {
			if ref == keyID {
				return true
			}
		}
	}
	return false
}

// ibPublicKey returns the Ed25519 key of a Multikey or a JsonWebKey method, or
// nil. A key ed25519KeyAcceptable refuses (non-canonical, or of small order)
// decodes to nil: it names no key, for every check that reads one.
func ibPublicKey(method map[string]any) ed25519.PublicKey {
	if raw := ibDecodedKey(method); raw != nil && ed25519KeyAcceptable(raw) {
		return ed25519.PublicKey(raw)
	}
	return nil
}

// ibDecodedKey is the 32 bytes a method's key material decodes to, before the
// key rule, or nil.
func ibDecodedKey(method map[string]any) []byte {
	if multibase, ok := method["publicKeyMultibase"].(string); ok {
		raw := ibB58Decode(strings.TrimPrefix(multibase, "z"))
		if strings.HasPrefix(multibase, "z") && len(raw) == 34 && raw[0] == 0xed && raw[1] == 0x01 {
			return raw[2:]
		}
		return nil
	}
	jwk, _ := method["publicKeyJwk"].(map[string]any)
	x, _ := jwk["x"].(string)
	raw, err := decodeCanonical(base64.RawURLEncoding, x)
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" || err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return raw
}

// ibB58Decode decodes base58-btc, returning nil for a character outside it.
func ibB58Decode(text string) []byte {
	number := new(big.Int)
	for _, char := range text {
		index := strings.IndexRune(ibB58, char)
		if index < 0 {
			return nil
		}
		number.Mul(number, big.NewInt(58)).Add(number, big.NewInt(int64(index)))
	}
	zeros := len(text) - len(strings.TrimLeft(text, "1"))
	return append(bytes.Repeat([]byte{0}, zeros), number.Bytes()...)
}

// ibThumbprint is the RFC 7638 thumbprint of an Ed25519 key, base64url unpadded.
func ibThumbprint(key ed25519.PublicKey) string {
	member := `{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(key) + `"}`
	sum := sha256.Sum256([]byte(member))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
