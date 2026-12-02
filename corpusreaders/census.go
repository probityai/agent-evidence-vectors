package corpusreaders

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CanonicalValue reads one JSON text the way the Go readers read bytes they did
// not write and returns strictCanonical of the value, the form
// strictjson.canonical gives for the Python readers' reading of the same bytes.
// It exists so a census (cmd/census, scripts/census/census.py) can hold the two
// languages to one value per file, not only to one admission.
func CanonicalValue(data []byte) (string, error) {
	var value any
	if err := strictDecode(data, &value); err != nil {
		return "", err
	}
	return strictCanonical(value)
}

// CensusPayloadDirs are the verification-fee payload sets a census judges, by
// the name each census line carries and the directory under the repository
// root: the committed table both readers are held to, and the 70 payloads of
// the r2 verifier, committed byte for byte with their SHA256SUMS.
var CensusPayloadDirs = [][2]string{
	{"committed", filepath.Join("corpusreaders", "testdata", "verification-fee-payloads")},
	{"verifier", filepath.Join("scripts", "census", "verifier-payloads")},
}

// Census writes the Go half of the parse, value and verdict census of the tree
// at root, one line per reading, in the line forms scripts/census/census.py
// writes for the Python half:
//
//	GOPARSE <path> OK|ERR          every *.json under corpora/ and corpusreaders/testdata/
//	GOVALUE <path> <sha256>        the sha256 of CanonicalValue, for a file GOPARSE admits
//	GOREADER <dir> <member> <kind> <ok|finding;...>   every corpus Judge reads
//	GOPAYLOAD <set>/<name> <decision>/<reason>        every verification-fee payload
//	GONETWORK <served> <column> <identifier|None>     network-spellings.json
//
// A line is a reading, never a judgement: scripts/census/census_diff.py compares
// two censuses and the two languages within one.
func Census(root string, out io.Writer) error {
	w := bufio.NewWriter(out)
	defer w.Flush()
	files, err := censusJSONFiles(root)
	if err != nil {
		return err
	}
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, rel)) // #nosec G304 -- the census reads the tree it is given
		if err != nil {
			return err
		}
		value, err := CanonicalValue(data)
		if err != nil {
			fmt.Fprintf(w, "GOPARSE %s ERR\n", rel)
			continue
		}
		sum := sha256.Sum256([]byte(value))
		fmt.Fprintf(w, "GOPARSE %s OK\nGOVALUE %s %s\n", rel, rel, hex.EncodeToString(sum[:16]))
	}
	if err := censusReaders(root, w); err != nil {
		return err
	}
	if err := censusPayloads(root, w); err != nil {
		return err
	}
	return censusNetworks(root, w)
}

func censusJSONFiles(root string) ([]string, error) {
	var files []string
	for _, top := range []string{"corpora", filepath.Join("corpusreaders", "testdata")} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".json") {
				rel, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				files = append(files, filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

func censusReaders(root string, w io.Writer) error {
	var dirs []string
	err := filepath.WalkDir(filepath.Join(root, "corpora"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == ManifestName {
			dirs = append(dirs, filepath.Dir(path))
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		result, err := Judge(dir)
		var unknown *UnknownSuiteError
		switch {
		case errors.As(err, &unknown):
			fmt.Fprintf(w, "GOREADER %s - REFUSED unknown-suite\n", rel)
			continue
		case err != nil:
			fmt.Fprintf(w, "GOREADER %s - ERROR %s\n", rel, censusWord(err.Error()))
			continue
		}
		for _, m := range result.Members {
			verdict := "ok"
			if !m.OK() {
				verdict = censusWord(strings.Join(m.Findings, ";"))
			}
			fmt.Fprintf(w, "GOREADER %s %s %s %s\n", rel, censusWord(m.ID), censusWord(m.Kind), verdict)
		}
		corpus := "ok"
		if len(result.Findings) > 0 {
			corpus = censusWord(strings.Join(result.Findings, ";"))
		}
		fmt.Fprintf(w, "GOREADER %s - CORPUS %s\n", rel, corpus)
	}
	return nil
}

func censusPayloads(root string, w io.Writer) error {
	c := verificationFee()
	for _, set := range CensusPayloadDirs {
		names, err := filepath.Glob(filepath.Join(root, set[1], "*.json"))
		if err != nil {
			return err
		}
		sort.Strings(names)
		for _, path := range names {
			body, err := os.ReadFile(path) // #nosec G304 -- the census reads the tree it is given
			if err != nil {
				return err
			}
			got := rlExpected{Decision: "rejected", Reason: c.malformed}
			var record any
			if err := strictDecode(body, &record); err == nil {
				got = c.decide(record)
			}
			name := strings.TrimSuffix(filepath.Base(path), ".json")
			fmt.Fprintf(w, "GOPAYLOAD %s/%s %s/%s\n", set[0], name, got.Decision, got.Reason)
		}
	}
	return nil
}

func censusNetworks(root string, w io.Writer) error {
	raw, err := os.ReadFile(filepath.Join(root, "corpusreaders", "testdata", "network-spellings.json"))
	if err != nil {
		return err
	}
	var table any
	if err := strictDecode(raw, &table); err != nil {
		return err
	}
	var served []any
	if doc, ok := table.(map[string]any); ok {
		served = append(served, rlList(doc["nonString"])...)
		for _, row := range rlList(doc["cases"]) {
			served = append(served, rlMap(row)["served"])
		}
	}
	for _, v := range served {
		key, err := strictCanonical(v)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "GONETWORK %s x402 %s\n", key, censusIdentifier(caip2Network(v)))
		fmt.Fprintf(w, "GONETWORK %s evm %s\n", key, censusIdentifier(evmNetwork(v)))
	}
	return nil
}

func censusIdentifier(s string) string {
	if s == "" {
		return "None"
	}
	return censusWord(s)
}

// censusWord keeps a census line's fields apart: a space or a line break in a
// reader's text becomes an underscore.
func censusWord(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return '_'
		}
		return r
	}, s)
}
