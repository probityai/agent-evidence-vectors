# The JSON number grammar of the corpus readers

A corpus here is read by a Python reader and by a Go reader. Both must decide the same
thing about every number in a record, or one record gets two verdicts. This file is the
one place that decision is written. The readers are written against it, the vectors are
generated from it, and a difference between a reader and this file is a defect in the
reader.

## 1. What a number token is

A number token is what RFC 8259 section 6 admits, and nothing else:

```
number = [ "-" ] int [ frac ] [ exp ]
int    = "0" / ( digit1-9 *DIGIT )
frac   = "." 1*DIGIT
exp    = ( "e" / "E" ) [ "-" / "+" ] 1*DIGIT
DIGIT  = "0" through "9", the ten ASCII digits
```

These are not number tokens, and a document that holds one where a value belongs is not
JSON: `NaN`, `Infinity`, `-Infinity`, a leading plus sign, a leading zero (`01`), a point
with no digit on either side (`1.`, `.5`), an exponent with no digit (`1e`), a hexadecimal
or binary form, an underscore, and a digit of any other script.

## 2. The two classes of token

- An **integer token** has no `frac` and no `exp`.
- A **float token** has a `frac`, an `exp`, or both. `1.0` and `1e2` are float tokens,
  although the values they write are whole.

The class is a property of the text. No rule below moves a token from one class to the
other.

## 3. The two profiles

A reader reads numbers under exactly one profile.

### The double profile

This is the profile of a reader that compares and computes with the numbers of a record.

- **D1.** An integer token of at most 4300 digits is the exact integer it writes. The sign
  is not a digit. `-0` is the integer 0.
- **D2.** An integer token of more than 4300 digits is refused: `integer-too-long`.
- **D3.** A float token is the IEEE 754 double nearest to the value it writes. A value
  halfway between two doubles goes to the one whose last bit is zero. A value too small
  for any double is read as zero and keeps its sign, so `1e-400` is `0.0` and `-1e-400`
  is `-0.0`. A float token has no length limit.
- **D4.** A float token whose nearest double is not finite is refused:
  `number-not-finite`. The edge is exact: a magnitude of 2^1024 - 2^970 or more is
  refused, and anything below it is read as the largest double. `1.7976931348623158e308`
  is read; `1.7976931348623159e308` and `1e400` are refused.
- **D5.** A number is false when its value is zero: `0`, `-0`, `0.0`, `-0.0`, `0e5` and
  `1e-400` are all false.

A reader decides D3 and D4 by exact arithmetic on the token's digits wherever its
platform's own parser is not exact for every token. Go's `strconv.ParseFloat` is not: it
keeps 800 digits, and reads `1` followed by 800 zeros and `e-800` as 0.1 (Go 1.26.8). The
Go reader therefore does not call it.

A refusal under D2 or D4 refuses the whole document before any field of it is read, the
same as a document that is not JSON.

The figure 4300 in D1 and D2 is the limit CPython's own integer parser applies by default.
The Python readers have refused longer integer tokens since they were written, because
the interpreter did. Writing the figure here makes it a rule the Go reader can hold, and
makes the Python reader hold it whatever limit the interpreter was started with.

### The token profile

This is the profile of a reader that writes a record's numbers back out, for a digest or
a canonical form.

- **T1.** Every number token is kept as the text it was written with. None is converted
  and none is refused, whatever its size.
- **T2.** The reader's encoder decides what each token means and names its own refusal.
  `testdata/json-encodings.json` holds those decisions, one column per encoding.

## 4. One answer for 1e400

`1e400` is a float token (section 2) past the largest double.

| Who reads it | What happens | Rule |
| --- | --- | --- |
| A double profile reader | The document is refused: `number-not-finite` | D4 |
| A token profile reader | The token is kept for its encoder | T1 |
| The CPython-compatible encoders | Refused: `float` | T2 |
| The RFC 8785 integer-profile digest | Refused: `integer-outside-safe-range` | T2 |
| The RFC 8785 member identifier | Refused: `number-not-finite` | T2 |

The last three rows are the `1e400` case of `testdata/json-encodings.json`. They can only
be reached when the token profile keeps the token, so a double profile rule must never be
put into the token profile's decoder.

## 5. Where each profile lives

| Profile | Python | Go |
| --- | --- | --- |
| double | `strictjson.loads` with no number hook | `decodeStrictJSON` (`strictrecord.go`) |
| token | `strictjson.loads` with `parse_int` and `parse_float` | `decodeJSONNumbers` (`pyjson.go`) |

The readers of holder-bound-credential, identity-assurance-levels and
destination-narrowed-exchange read the double profile in both languages, through the
record entries `strictjson.loads_record` and `decodeStrictJSON`. Those two entries also hold
the nesting rule of `JSON-NESTING.md`; `strictjson.loads` alone does not.

## 6. How the readers are held to this file

- `scripts/json-number-grammar-test.py` is the reference. It decides each token by exact
  arithmetic on its digits and never calls the parser it judges. `--write` writes
  `testdata/json-number-vectors.json` from it: every edge named above from both sides,
  tokens drawn from the grammar, and tokens broken by one edit.
- The same script, run with no argument, refuses vectors that differ from the reference
  and refuses a Python reader that differs from the vectors, in both profiles.
- `strictrecord_test.go` refuses a Go reader that differs from the same vectors, in both
  profiles.
- `--fuzz N --seed S --out FILE` draws documents nobody listed, checks the Python reader
  against the reference on each, and writes them with their answers. The Go test reads the
  file named by `AEV_NUMBER_FUZZ`. One draw of 600 documents is committed as
  `testdata/json-number-fuzz.jsonl`, so every run compares documents, and a proof run
  names a larger fresh draw.

A change to a rule is made here first, then in the reference, and the vectors are
rewritten with `--write`. A reader is never changed to an answer this file does not give.
