package corpusreaders

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/probityai/agent-evidence-vectors/internal/identifiers"
)

func init() { register(attestationEnvelope{}) }

// attestationEnvelope judges corpora/vectors-attestation-envelope/. Each member is
// one 128-octet iqa attestation envelope of section 7.2 of
// draft-li-rttp-iqa-addressing-03, as hex, with the instant the receiver read it.
// The record carries no key: this reader holds the one test key section 7.2.1
// publishes and applies it to every frame. The checks run in the order of the
// Python reader, and the first that fails is the reason:
//
//  1. contract_id_missing; 2. contract_id_unknown;
//  3. record_malformed: frame is lowercase hex of whole octets, and readAt is a
//     JSON integer of Unix seconds from 0 to 2^53-1;
//  4. the checks of ae128Read, from length_not_128 to attestation_mismatch.
//
// A frame that passes them all is accept with reason frame_accepted, which says the
// bytes are well-formed and authenticate, and nothing about reliance.
type attestationEnvelope struct{}

var aenvContractID = identifiers.Identifier("agent-evidence-vectors/predicate/v1/attestation-envelope")

const (
	// aenvTestKey is the organ test key section 7.2.1 of the draft prints. It is a
	// public test parameter, not a secret.
	aenvTestKey   = "PLSF-TEST-ORG-KEY-00012345678901"
	aenvMaxReadAt = 1<<53 - 1
)

func (attestationEnvelope) Suite() string { return "attestation-envelope/v1" }

type aenvRetained struct {
	FrameOctets *int    `json:"frameOctets"`
	FrameSHA256 *string `json:"frameSha256"`
	ReadAt      *uint64 `json:"readAt"`
}

type aenvVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Retained aenvRetained      `json:"retained"`
}

// aenvRecord keeps the members by their exact names, as decodeStrictJSON returns
// them. encoding/json matches a struct field whatever the case of the key, so a
// "ReadAt" would fill a clock the Python reader never sees.
type aenvRecord map[string]any

func aenvLoad(caseDir string) (aenvRecord, error) {
	body, err := readIn(caseDir, "record.json")
	if err != nil {
		return nil, fmt.Errorf("record.json cannot be read: %w", err)
	}
	loaded, err := decodeStrictJSON(body)
	if err != nil {
		return nil, fmt.Errorf("record.json does not parse: %w", err)
	}
	record, ok := loaded.(map[string]any)
	if !ok {
		return nil, errors.New("record.json does not parse: it is not an object")
	}
	return record, nil
}

func (attestationEnvelope) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v aenvVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = aenvJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func aenvJudgeMember(caseDir string, v aenvVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	record, err := aenvLoad(caseDir)
	if err != nil {
		return append(findings, err.Error())
	}
	if !reflect.DeepEqual(aenvRetain(record), v.Retained) {
		findings = append(findings, "retained fields: the record gives something other than the manifest declares")
	}
	if got := aenvDecide(record); got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

// aenvFrame is the octets of frame, and whether it is lowercase hex of whole octets.
func aenvFrame(r aenvRecord) ([]byte, bool) {
	text, ok := r["frame"].(string)
	if !ok || strings.ToLower(text) != text {
		return nil, false
	}
	frame, err := hex.DecodeString(text)
	return frame, err == nil
}

// aenvReadAt is the instant of reading, and whether it is an integer token in range.
// ParseInt refuses a fraction and an exponent, so 1.0 and 1e3 are not whole seconds
// here, as they are not in the Python reader.
func aenvReadAt(r aenvRecord) (uint64, bool) {
	token, _ := r["readAt"].(json.Number)
	value, err := strconv.ParseInt(token.String(), 10, 64)
	if err != nil || value < 0 || value > aenvMaxReadAt {
		return 0, false
	}
	return uint64(value), true
}

func aenvRetain(r aenvRecord) aenvRetained {
	var kept aenvRetained
	if frame, ok := aenvFrame(r); ok {
		octets, digest := len(frame), sha(frame)
		kept.FrameOctets, kept.FrameSHA256 = &octets, &digest
	}
	if readAt, ok := aenvReadAt(r); ok {
		kept.ReadAt = &readAt
	}
	return kept
}

func aenvDecide(r aenvRecord) scDecision {
	named, present := r["contractId"]
	if !present {
		return scDecision{"reject", "contract_id_missing"}
	}
	contract, isText := named.(string)
	if !isText || identifiers.CanonicalIdentifier(contract) != aenvContractID {
		return scDecision{"reject", "contract_id_unknown"}
	}
	frame, framed := aenvFrame(r)
	readAt, timed := aenvReadAt(r)
	if !framed || !timed {
		return scDecision{"reject", "record_malformed"}
	}
	decision, reason := ae128Read(frame, []byte(aenvTestKey), true, readAt)
	return scDecision{decision, reason}
}
