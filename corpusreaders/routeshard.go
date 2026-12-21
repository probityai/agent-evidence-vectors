package corpusreaders

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/probityai/agent-evidence-vectors/internal/identifiers"
)

func init() { register(routeShard{}) }

// routeShard judges corpora/vectors-rttp-route-shard/. Each member is one
// client's derivation of the ROUTE_SHARD address of
// draft-li-rttp-iqa-addressing-02 (sections 4.2, 4.4, 7.2.1, 9.1 and 13): the
// first 16 octets of the SHA-256 of the ASCII bytes of the canonical authority.
// The reader recomputes every address with the standard library and applies
// the checks the Python reader applies, in the same order:
//
//  1. contract_id_missing; 2. contract_id_unknown;
//  3. unicode_label_mapped: no Unicode label was mapped to an A-label;
//  4. noncanonical_authority_derived: an authority that is not canonical
//     (uppercase, non-ASCII, a port, userinfo, a query, a fragment, an empty
//     label, a trailing dot or any space) was refused, not derived;
//  5. canonical_authority_refused: a canonical authority was not refused;
//  6. derivation_input_not_authority: the hashed string is the authority alone;
//  7. route_shard_wrong: the address is the first 16 octets of the SHA-256 of
//     that string;
//  8. display_form_sole_identifier: the 8-hex display form is never the sole
//     identifier of the subject.
//
// A record that passes all eight is conformant with reason
// derivation_follows_source. The canonical authority is the one of section 4.4
// with the ABNF of section 4.1 of -02: three dot-separated labels of a-z, 0-9
// and "-". Draft -03 adds a rule that a label does not begin with a hyphen,
// which the reader does not apply.
type routeShard struct{}

var rshContractID = identifiers.Identifier("agent-evidence-vectors/predicate/v1/rttp-route-shard")

const (
	rshMapped      = "mapped_from_unicode_label"
	rshShardOctets = 16
)

func (routeShard) Suite() string { return "rttp-route-shard/v1" }

type rshRetained struct {
	Identifier string `json:"identifier"`
	Shards     string `json:"shards"`
}

type rshVector struct {
	ID       string            `json:"id"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"`
	Expected scDecision        `json:"expected"`
	Retained rshRetained       `json:"retained"`
}

type rshDerivation struct {
	Input      string `json:"input"`
	Path       string `json:"path"`
	Presented  string `json:"presented"`
	Refused    bool   `json:"refused"`
	RouteShard string `json:"routeShard"`
}

// UnmarshalJSON reads a derivation by its exact member names. encoding/json
// matches a struct field whatever the case of the key, so "Refused": true would
// read as the refused state the Python reader never sees. A derivation is refused
// only when its refused member is the JSON value true; any other value or
// spelling is a derivation that took effect and every check reads it as one.
func (d *rshDerivation) UnmarshalJSON(body []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		return err
	}
	for name, into := range map[string]*string{
		"input": &d.Input, "path": &d.Path, "presented": &d.Presented, "routeShard": &d.RouteShard,
	} {
		if raw, ok := members[name]; ok {
			if err := json.Unmarshal(raw, into); err != nil {
				return fmt.Errorf("derivation member %s: %w", name, err)
			}
		}
	}
	d.Refused = string(members["refused"]) == "true"
	return nil
}

type rshRecord struct {
	ContractID  json.RawMessage `json:"contractId"`
	Derivations []rshDerivation `json:"derivations"`
	Routing     struct {
		Identifier *string `json:"identifier"`
	} `json:"routing"`
}

func (routeShard) Judge(dir string, raw []byte) (*Result, error) {
	var manifest scManifest
	if err := strictUnmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%s/MANIFEST.json does not parse: %w", dir, err)
	}
	result := &Result{}
	for _, entry := range manifest.Vectors {
		var v rshVector
		if err := strictUnmarshal(entry, &v); err != nil {
			result.Findings = append(result.Findings, fmt.Sprintf("a manifest row does not parse: %v", err))
			continue
		}
		member := Member{ID: v.ID, Kind: v.Expected.Decision}
		member.Findings = rshJudgeMember(filepath.Join(dir, v.Path), v)
		result.Members = append(result.Members, member)
	}
	if finding := scCorpusDigest(manifest); finding != "" {
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func rshJudgeMember(caseDir string, v rshVector) []string {
	findings := acFileFindings(caseDir, v.Files)
	var record rshRecord
	if err := scReadJSON(caseDir, "record.json", &record); err != nil {
		return append(findings, err.Error())
	}
	if kept := rshRetain(record); !reflect.DeepEqual(kept, v.Retained) {
		findings = append(findings, "retained fields: the record gives something other than the manifest declares")
	}
	if got := rshDecide(record); got != v.Expected {
		findings = append(findings, fmt.Sprintf("derived %s/%s, the manifest declares %s/%s",
			got.Decision, got.Reason, v.Expected.Decision, v.Expected.Reason))
	}
	return findings
}

// rshAuthority is the authority of a string a client was given: no scheme, no
// "//", no action.
func rshAuthority(presented string) string {
	rest := presented
	if _, after, found := strings.Cut(presented, "://"); found {
		rest = after
	}
	authority, _, _ := strings.Cut(rest, "/")
	return authority
}

// rshCanonical is the canonical authority of section 4.4: exactly three
// dot-separated labels, each one or more of a-z, 0-9 and "-". It reads bytes, so
// every non-ASCII or invalid UTF-8 byte fails.
func rshCanonical(authority string) bool {
	labels := strings.Split(authority, ".")
	if len(labels) != 3 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// rshShard is the first 16 octets of the SHA-256 of the UTF-8 bytes of text, as hex.
func rshShard(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:rshShardOctets])
}

func rshIdentifier(r rshRecord) string {
	if r.Routing.Identifier == nil {
		return "full_hash"
	}
	return *r.Routing.Identifier
}

func rshRetain(r rshRecord) rshRetained {
	shards := make([]string, 0, len(r.Derivations))
	for _, d := range r.Derivations {
		if d.Refused {
			shards = append(shards, "refused")
		} else {
			shards = append(shards, d.RouteShard)
		}
	}
	return rshRetained{Identifier: rshIdentifier(r), Shards: strings.Join(shards, "|")}
}

// rshAny reports whether any derivation the client produced (or refused, when
// refused is true) satisfies fails.
func rshAny(r rshRecord, refused bool, fails func(rshDerivation) bool) bool {
	for _, d := range r.Derivations {
		if d.Refused == refused && fails(d) {
			return true
		}
	}
	return false
}

func rshDecide(r rshRecord) scDecision {
	var contract string
	known := len(r.ContractID) > 0 && strictUnmarshal(r.ContractID, &contract) == nil &&
		identifiers.CanonicalIdentifier(contract) == rshContractID
	checks := []struct {
		reason string
		fails  bool
	}{
		{"contract_id_missing", len(r.ContractID) == 0},
		{"contract_id_unknown", len(r.ContractID) > 0 && !known},
		{"unicode_label_mapped", rshAny(r, false, func(d rshDerivation) bool { return d.Path == rshMapped })},
		{"noncanonical_authority_derived", rshAny(r, false, func(d rshDerivation) bool {
			return !rshCanonical(rshAuthority(d.Presented))
		})},
		{"canonical_authority_refused", rshAny(r, true, func(d rshDerivation) bool {
			return rshCanonical(rshAuthority(d.Presented))
		})},
		{"derivation_input_not_authority", rshAny(r, false, func(d rshDerivation) bool {
			return d.Input != rshAuthority(d.Presented)
		})},
		{"route_shard_wrong", rshAny(r, false, func(d rshDerivation) bool {
			return d.RouteShard != rshShard(d.Input)
		})},
		{"display_form_sole_identifier", rshIdentifier(r) == "display_form"},
	}
	for _, check := range checks {
		if check.fails {
			return scDecision{"nonconformant", check.reason}
		}
	}
	return scDecision{"conformant", "derivation_follows_source"}
}
