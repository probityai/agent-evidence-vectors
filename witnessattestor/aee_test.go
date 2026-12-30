package witnessattestor

// Tests for the emit seam and the served schema. These compile against the
// go-witness module (see BUILD-NOTES.md for wiring); the vector-driven
// refusal subtests additionally load reject-vector bodies from the sibling
// vector suite and skip only when the absent suite is explicitly waived.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/probityai/agent-evidence-vectors/aee"
	"github.com/probityai/agent-evidence-vectors/aeetest"
)

// Emit-refusal (the widened attestor-refuses behavior assertion): the seam
// must error, never sign, on gate-1 faults AND gate-0 faults AND recompute
// faults. Synthetic bodies exercise it without the vector suite.
func TestEmitSeamRefusesSyntheticFaults(t *testing.T) {
	cases := map[string][]byte{
		"gate1-method-inflation":  aeetest.Build(aeetest.Options{RecordMethod: "reconstructed"}),
		"gate1-batch-root":        aeetest.Build(aeetest.Options{TamperBatchRoot: true}),
		"gate0-vocabulary-digest": aeetest.Build(aeetest.Options{TamperVocabularyDigest: true}),
		"gate0-coverage":          aeetest.Build(aeetest.Options{ExtraManifestAttack: true}),
		"recompute-mismatch":      aeetest.Build(aeetest.Options{Result: "pass"}),
	}
	for name, body := range cases {
		if _, err := aee.VerifyForEmit(body); err == nil {
			t.Errorf("%s: emit seam would sign a statement the suite rejects", name)
		}
	}
	if _, err := aee.VerifyForEmit(aeetest.Build(aeetest.Options{})); err != nil {
		t.Errorf("emit seam refused a valid statement: %v", err)
	}
}

// The production suite lists statement paths in MANIFEST.json. A flat
// filename carries no verdict. Replay every reject, including the gate
// and recomputation faults, without treating indeterminate rows as rejects.
func TestEmitSeamRefusesVectorBodies(t *testing.T) {
	dir := os.Getenv("AEE_VECTORS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "vectors")
	}
	suite, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) && os.Getenv("AEE_SKIP_VECTORS") == "1" {
		t.Skipf("vector suite not present at %s and AEE_SKIP_VECTORS=1 set; skipping vector-driven emit-refusal", dir)
	}
	if err != nil {
		t.Fatalf("open vector suite at %s (set AEE_VECTORS_DIR, or AEE_SKIP_VECTORS=1 for an absent suite): %v", dir, err)
	}
	t.Cleanup(func() {
		if err := suite.Close(); err != nil {
			t.Errorf("close vector suite: %v", err)
		}
	})
	files, err := emitRejectFiles(suite.FS())
	if err != nil {
		t.Fatalf("emit-refusal suite at %s: %v", dir, err)
	}
	for _, name := range files {
		t.Run(name, func(t *testing.T) {
			body, err := fs.ReadFile(suite.FS(), name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := aee.VerifyForEmit(body); err == nil {
				t.Errorf("%s: emit seam would sign a reject vector", name)
			}
		})
	}
}

type emitVector struct {
	Kind string `json:"kind"`
	File string `json:"file"`
}

func emitRejectFiles(suite fs.FS) ([]string, error) {
	raw, err := fs.ReadFile(suite, "MANIFEST.json")
	if errors.Is(err, fs.ErrNotExist) {
		return stagedEmitRejectFiles(suite)
	}
	if err != nil {
		return nil, err
	}
	var m struct {
		Vectors []emitVector   `json:"vectors"`
		Index   []emitVector   `json:"index"`
		Counts  map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse MANIFEST.json: %w", err)
	}
	if m.Vectors == nil {
		m.Vectors = m.Index
	}
	return manifestEmitRejectFiles(m.Vectors, m.Counts)
}

func manifestEmitRejectFiles(rows []emitVector, counts map[string]int) ([]string, error) {
	var files []string
	seen := make(map[string]bool)
	for _, v := range rows {
		if v.Kind != "reject" {
			continue
		}
		if !fs.ValidPath(v.File) || v.File == "." || seen[v.File] {
			return nil, fmt.Errorf("invalid or repeated reject file %q in MANIFEST.json", v.File)
		}
		seen[v.File] = true
		files = append(files, v.File)
	}
	if len(files) == 0 {
		return nil, errors.New("MANIFEST.json lists no reject vectors")
	}
	if count, ok := counts["reject"]; ok && len(files) != count {
		return nil, fmt.Errorf("MANIFEST.json declares %d rejects but lists %d", count, len(files))
	}
	return files, nil
}

// Before a manifest is generated, staged suites keep the bodies in a
// verdict directory. Metadata alone must never count as a replay.
func stagedEmitRejectFiles(suite fs.FS) ([]string, error) {
	for _, dir := range []string{"reject", "invalid"} {
		entries, err := fs.ReadDir(suite, dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var files []string
		for _, entry := range entries {
			if !entry.IsDir() && path.Ext(entry.Name()) == ".json" {
				files = append(files, path.Join(dir, entry.Name()))
			}
		}
		if len(files) > 0 {
			return files, nil
		}
	}
	return nil, errors.New("no MANIFEST.json or staged reject vectors")
}

func TestEmitRejectFiles(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest string
		staged   string
		want     []string
		wantErr  string
	}{
		{
			name: "manifest wins over staged files",
			manifest: `{"vectors":[
                {"kind":"accept","file":"a"},
                {"kind":"reject","file":"statements/x.json"},
                {"kind":"indeterminate","file":"i"},
                {"kind":"reject","file":"statements/z.json"}
            ],"counts":{"reject":2}}`,
			staged: "reject/old.json",
			want:   []string{"statements/x.json", "statements/z.json"},
		},
		{name: "alternate index", manifest: `{"index":[{"kind":"reject","file":"v.json"}]}`, want: []string{"v.json"}},
		{name: "reject directory", staged: "reject/body.json", want: []string{"reject/body.json"}},
		{name: "invalid directory", staged: "invalid/body.json", want: []string{"invalid/body.json"}},
		{name: "metadata only", staged: "reject/INDEX.md", wantErr: "no MANIFEST.json or staged reject vectors"},
		{name: "corrupt manifest", manifest: `{`, staged: "reject/old.json", wantErr: "parse MANIFEST.json: unexpected end of JSON input"},
		{name: "no rejects", manifest: `{"vectors":[{"kind":"accept"}]}`, staged: "invalid/old.json", wantErr: "MANIFEST.json lists no reject vectors"},
		{name: "missing path", manifest: `{"vectors":[{"kind":"reject"}]}`, wantErr: `invalid or repeated reject file "" in MANIFEST.json`},
		{name: "outside suite", manifest: `{"vectors":[{"kind":"reject","file":"../x"}]}`, wantErr: `invalid or repeated reject file "../x" in MANIFEST.json`},
		{name: "repeated file", manifest: `{"vectors":[{"kind":"reject","file":"x"},{"kind":"reject","file":"x"}]}`, wantErr: `invalid or repeated reject file "x" in MANIFEST.json`},
		{name: "missing row", manifest: `{"counts":{"reject":2},"vectors":[{"kind":"reject","file":"x"}]}`, wantErr: "MANIFEST.json declares 2 rejects but lists 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suite := fstest.MapFS{}
			if tc.manifest != "" {
				suite["MANIFEST.json"] = &fstest.MapFile{Data: []byte(tc.manifest)}
			}
			if tc.staged != "" {
				suite[tc.staged] = &fstest.MapFile{}
			}
			got, err := emitRejectFiles(suite)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("got error %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, %v; want %v, nil", got, err, tc.want)
			}
		})
	}
}

// MarshalJSON must be exactly the validated predicate bytes, and must
// refuse to serialize before validation.
func TestMarshalIsValidatedPredicateBytes(t *testing.T) {
	a := New()
	if _, err := json.Marshal(a); err == nil {
		t.Fatal("unvalidated attestor serialized an empty predicate")
	}
	body := aeetest.Build(aeetest.Options{})
	statement, err := aee.ParseStatement(body)
	if err != nil {
		t.Fatal(err)
	}
	a.predicateRaw = statement.PredicateRaw
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(statement.PredicateRaw) {
		t.Fatal("marshaled predicate drifted from validated bytes")
	}
}

// Schema round-trip losslessness: the served schema must round-trip through
// the invopop type without dropping top-level structure; drift here would
// mean Schema() serves less than the published schema.
func TestSchemaRoundTripLossless(t *testing.T) {
	var want map[string]any
	if err := json.Unmarshal(embeddedSchema, &want); err != nil {
		t.Fatalf("embedded schema does not parse: %v", err)
	}
	served := New().Schema()
	out, err := json.Marshal(served)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"$schema", "$id", "type", "required", "properties", "$defs"} {
		if _, ok := want[key]; !ok {
			continue
		}
		if _, ok := got[key]; !ok {
			t.Errorf("schema round-trip dropped top-level %q", key)
		}
	}
	wantProps := want["properties"].(map[string]any)
	gotProps, ok := got["properties"].(map[string]any)
	if !ok {
		t.Fatal("round-tripped schema lost the properties object")
	}
	wantKeys := make([]string, 0, len(wantProps))
	for k := range wantProps {
		wantKeys = append(wantKeys, k)
	}
	for _, k := range wantKeys {
		if _, ok := gotProps[k]; !ok {
			t.Errorf("schema round-trip dropped property %q", k)
		}
	}
	if !reflect.DeepEqual(want["required"], got["required"]) {
		t.Errorf("schema round-trip changed required: %v vs %v", want["required"], got["required"])
	}
}
