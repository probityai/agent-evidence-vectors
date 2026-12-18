# The JSON nesting rule of the corpus readers

The readers of holder-bound-credential, identity-assurance-levels and
destination-narrowed-exchange read each record in Python and in Go. Each language's JSON
parser stops at its own depth, and the Python reader's own walks over a record stop at
another, so a record nested deep enough was read by one reader and refused or crashed by the
other. This file is the one depth rule both readers hold. `JSON-NUMBERS.md` is its sibling
for numbers.

## 1. The rule

- **N1.** The depth of a document is the largest number of arrays and objects open at one
  point of its text. The top-level `[` or `{` is level 1; a document that is one scalar has
  depth 0; `[[]]` and `{"a":[]}` have depth 2; `[[],[],[]]` has depth 2.
- **N2.** A document of depth 128 or less is read. A document of depth 129 or more is
  refused: `nesting-too-deep`. The readers answer a refused record `record_malformed`, as
  they answer any record they cannot decode, and a refused JWT header or claims set inside
  a holder-bound-credential proof as a proof that does not decode (`proof_malformed`).

## 2. How the depth is counted

On the document's text, after the bytes are found to be UTF-8 and before any JSON parser
runs:

- Outside a string, each `[` or `{` opens a level and each `]` or `}` closes one. A closer
  with no level open counts nothing, so a run of closers cannot hide the levels after it.
- A string runs from a `"` met outside a string to the next `"` that no backslash takes.
  Inside it nothing counts, and a backslash takes the character after it.
- The scan stops at the first level past 128.

On valid JSON this is the container nesting of the parsed value. On text that is not JSON
the parser would refuse it anyway, so the two readers still both refuse; the scan only
decides which name the refusal carries, and both readers scan first. The structural
characters are ASCII and no UTF-8 multi-byte sequence holds an ASCII byte, so the Python
reader counting code points and the Go reader counting bytes count the same.

## 3. Why 128

128 is below every point at which either reader fails on its own, with a wide margin
(measured 29 Nov 2026):

| Where | Stops at |
| --- | --- |
| Go `encoding/json` (`maxNestingDepth`, go1.26.8) | 10000 levels |
| CPython `json.loads` | 9997 (3.12), 9998 (3.13), 65160 (3.14) levels |
| The RFC 8785 canonicalizer `a2ajcs.canonicalize`, default recursion limit 1000 | about 497 levels, fewer under a test runner's stack |

The lowest is the Python reader's own recursion after the parse, so before this rule a
destination-narrowed-exchange record nested 700 deep inside a statement crashed the Python
reader while the Go reader answered. 128 is a quarter of that figure, is the depth the
repository's audit-record reader already allows (`MAX_DEPTH` in `auditrecord.py`,
`arMaxDepth` in `auditrecord.go`), and is twelve times the deepest member of the three
corpora (5, 5 and 10 levels). Because the depth is refused before the parse, no parser's
limit and no interpreter setting decides a record deeper than 128. An interpreter started
with a recursion limit below about 400 could still fail on a record of 128 levels; that
setting is outside the rule.

## 4. Where the rule lives

| Python | Go |
| --- | --- |
| `strictjson.nesting_depth`, `strictjson.loads_record` | `nestingDepth`, `decodeStrictJSON` (`strictrecord.go`) |

`strictjson.loads` does not hold the rule: its other callers are readers whose Go twins still
read through `decodeJSONNumbers`, which stops at 10000 levels, and a rule on one side only
would widen their difference. They take it when they move to the record entries.

## 5. How the readers are held to this file

- `scripts/json-nesting-test.py` is the reference. It builds documents whose depth is known
  from how they were built, counts with a second, separately written scan, and never asks the
  reader it judges. `--write` writes `testdata/json-nesting-vectors.json` (the edges named
  here, from both sides) and the committed draw `testdata/json-nesting-fuzz.jsonl`; with no
  argument it refuses vectors or a Python reader that drifted.
- `strictnesting_test.go` holds the Go reader to the same files, and to a fresh draw named by
  `AEV_NESTING_FUZZ` (`--fuzz N --seed S --out FILE`).
- `tests/test_json_nesting.py` and `strictnesting_test.go` build the same records for each of
  the three readers at 128 and 129 levels and expect the same answers.

A change to the rule is made here first, then in the reference, and the vectors are
rewritten with `--write`.
