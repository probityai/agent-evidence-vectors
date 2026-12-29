package corpusreaders

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"

	"github.com/probityai/agent-evidence-vectors/aee"
)

func init() { register(descriptorDigest{}) }

// descriptorDigest judges corpora/vectors-tool-descriptor-digest/. Each member is
// one pin and one observation of an MCP tool descriptor, each a descriptor, the
// digest computed from it and, when named, a profile. The reader derives each
// member's decision with the rules the Python reader applies. What is read at all
// is readRecord's grammar; the checks then run in this order:
//
//  1. record_not_ijson: a string anywhere in the record is not I-JSON;
//  2. contract_id_missing; 3. contract_id_unknown;
//  4. side_incomplete: the pin and the observation are each an object with a
//     descriptor object and a digest string;
//  5. profile_unknown: a profile member, where present, is one of the three;
//  6. descriptor_not_canonicalizable: each descriptor under a profile has an RFC
//     8785 form, its numbers integer-valued and below 2^53 in any notation;
//  7. digest_not_recomputed: each stated digest under a profile equals the one
//     recomputed from its descriptor.
//
// A record that passes is then compared: a side with no profile member is a gap
// (profile_absent), two profiles that differ are a gap (profiles_differ) even
// when the digests are equal, equal profiles with different digests are
// contradicted (descriptor_changed), and equal profiles with equal digests are a
// match (descriptor_unchanged). The RFC 8785 bytes come from aee.Canonicalize
// over the descriptor's own bytes, not from a copy of the Python encoder.
type descriptorDigest struct{}

const (
	ddContractID = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/tool-descriptor-digest"
	ddNDI        = "name-description-inputschema.omit-absent.jcs"
	ddNDIO       = "name-description-inputschema-outputschema.empty-description.jcs"
	ddWhole      = "whole-descriptor.omit-absent.jcs"
)

func (descriptorDigest) Suite() string { return "tool-descriptor-digest/v1" }

type ddRetained struct {
	DigestsEqual string `json:"digestsEqual"`
	Observation  string `json:"observation"`
	Pin          string `json:"pin"`
}

type ddVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Retained ddRetained        `json:"retained"`
}

// ddSide is one side of a record. profile and digest are nil, and descriptor is
// nil, when the member is absent or is not of the type the side needs; named says
// whether a profile member is there at all. profileNotIJSON and digestNotIJSON say
// that the member is a string which is not I-JSON text: encoding/json holds a lone
// surrogate as U+FFFD, so the decoded value is not what the record spells.
type ddSide struct {
	named           bool
	profile         *string
	profileNotIJSON bool
	digest          *string
	digestNotIJSON  bool
	descriptor      rawObject
}

type ddRecord struct {
	notIJSON    bool
	contractID  json.RawMessage
	pin         ddSide
	observation ddSide
}

func ddReadSide(raw json.RawMessage) ddSide {
	members, _ := objectOf(raw)
	var side ddSide
	profile, named := members["profile"]
	side.named = named
	if text, ok := stringOf(profile); ok {
		side.profile = &text
		side.profileNotIJSON = aee.CheckIJSON(bytes.TrimSpace(profile)) != nil
	}
	if text, ok := stringOf(members["digest"]); ok {
		side.digest = &text
		side.digestNotIJSON = aee.CheckIJSON(bytes.TrimSpace(members["digest"])) != nil
	}
	side.descriptor, _ = objectOf(members["descriptor"])
	return side
}

// ddRead reads one record. An error means the bytes hold no record, so there is no
// decision to give.
func ddRead(raw []byte) (ddRecord, error) {
	err := readRecord(raw)
	if err != nil && !errors.Is(err, errNotIJSON) {
		return ddRecord{}, err
	}
	members, _ := objectOf(raw)
	return ddRecord{
		notIJSON:    errors.Is(err, errNotIJSON),
		contractID:  members["contractId"],
		pin:         ddReadSide(members["pin"]),
		observation: ddReadSide(members["observation"]),
	}, nil
}

func (descriptorDigest) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v ddVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = ddJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func ddJudgeMember(caseDir string, v ddVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	body, err := readIn(caseDir, "record.json")
	if err != nil {
		return append(findings, fmt.Sprintf("record.json cannot be read: %v", err))
	}
	record, err := ddRead(body)
	if err != nil {
		return append(findings, fmt.Sprintf("record.json does not parse: %v", err))
	}
	if kept := ddRetain(record); !reflect.DeepEqual(kept, v.Retained) {
		findings = append(findings, "retained fields: the record gives something other than the manifest declares")
	}
	if got := ddDecide(record); got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

func ddStated(s ddSide) string {
	switch {
	case !s.named:
		return "absent"
	case s.profile == nil:
		return "not-a-string"
	case s.profileNotIJSON:
		return "not-ijson"
	}
	return *s.profile
}

// ddSameDigest says whether both digests are I-JSON strings and equal. Two strings
// that are not I-JSON text are never equal: "\ud800" and "\udc00" differ, and both
// decode to U+FFFD.
func ddSameDigest(a, b ddSide) bool {
	return a.digest != nil && b.digest != nil && !a.digestNotIJSON && !b.digestNotIJSON && *a.digest == *b.digest
}

func ddRetain(r ddRecord) ddRetained {
	return ddRetained{
		DigestsEqual: strconv.FormatBool(ddSameDigest(r.pin, r.observation)),
		Observation:  ddStated(r.observation),
		Pin:          ddStated(r.pin),
	}
}

func ddKnown(profile *string) bool {
	return profile != nil && (*profile == ddNDI || *profile == ddNDIO || *profile == ddWhole)
}

// ddProject is the members a profile covers, with its absent-member rule applied.
func ddProject(descriptor rawObject, profile string) rawObject {
	out := rawObject{}
	if profile == ddWhole {
		for key, value := range descriptor {
			if key != "_meta" {
				out[key] = value
			}
		}
		return out
	}
	covered := []string{"name", "description", "inputSchema"}
	if profile == ddNDIO {
		covered = append(covered, "outputSchema")
	}
	for _, key := range covered {
		if value, ok := descriptor[key]; ok {
			out[key] = value
		}
	}
	if profile == ddNDIO {
		if _, ok := stringOf(out["description"]); !ok {
			out["description"] = json.RawMessage(`""`)
		}
	}
	return out
}

// ddDigest is sha256- and the base64 of the SHA-256 of the RFC 8785 bytes of the
// projection. The caller has passed the record through readRecord, so no name here
// was changed by a decode.
func ddDigest(descriptor rawObject, profile string) (string, error) {
	projected, err := json.Marshal(ddProject(descriptor, profile))
	if err != nil {
		return "", err
	}
	canonical, err := aee.Canonicalize(projected)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

type ddCheck struct {
	reason string
	fails  bool
}

// ddSides is the two sides, for the checks that read both.
func ddSides(r ddRecord) []ddSide { return []ddSide{r.pin, r.observation} }

func ddIncomplete(r ddRecord) bool {
	return slices.ContainsFunc(ddSides(r), func(s ddSide) bool { return s.descriptor == nil || s.digest == nil })
}

func ddUnknownProfile(r ddRecord) bool {
	return slices.ContainsFunc(ddSides(r), func(s ddSide) bool { return s.named && !ddKnown(s.profile) })
}

// ddProfiled reports whether the side's digest can be recomputed: a known profile
// over a descriptor.
func ddProfiled(s ddSide) bool { return ddKnown(s.profile) && s.descriptor != nil }

func ddUncanonicalizable(r ddRecord) bool {
	for _, side := range ddSides(r) {
		if !ddProfiled(side) {
			continue
		}
		if _, err := ddDigest(side.descriptor, *side.profile); err != nil {
			return true
		}
	}
	return false
}

func ddNotRecomputed(r ddRecord) bool {
	for _, side := range ddSides(r) {
		if !ddProfiled(side) {
			continue
		}
		got, err := ddDigest(side.descriptor, *side.profile)
		if err != nil || side.digest == nil || got != *side.digest {
			return true
		}
	}
	return false
}

func ddDecide(r ddRecord) scDecision {
	contract, isText := stringOf(r.contractID)
	checks := []ddCheck{
		{"record_not_ijson", r.notIJSON},
		{"contract_id_missing", r.contractID == nil},
		{"contract_id_unknown", r.contractID != nil && (!isText || contract != ddContractID)},
		{"side_incomplete", ddIncomplete(r)},
		{"profile_unknown", ddUnknownProfile(r)},
		{"descriptor_not_canonicalizable", ddUncanonicalizable(r)},
		{"digest_not_recomputed", ddNotRecomputed(r)},
	}
	for _, check := range checks {
		if check.fails {
			return scDecision{"refused", check.reason}
		}
	}
	switch {
	case !r.pin.named || !r.observation.named:
		return scDecision{"gap", "profile_absent"}
	case *r.pin.profile != *r.observation.profile:
		return scDecision{"gap", "profiles_differ"}
	case !ddSameDigest(r.pin, r.observation):
		return scDecision{"contradicted", "descriptor_changed"}
	}
	return scDecision{"match", "descriptor_unchanged"}
}
