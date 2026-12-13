# Rttp route-shard vectors

Cases for `rttp-route-shard/v1`: one client's derivation of the ROUTE_SHARD address of an
`rttp` authority, judged against section 4.4 of draft-li-rttp-iqa-addressing-02 (RTTP and IQA
addressing). The address is the first 16 octets of the SHA-256 of the ASCII bytes of the
canonical authority, and the draft fixes what goes in (the authority alone, lowercase
US-ASCII, exactly three dot-separated labels), what is refused (uppercase is not normalised,
non-ASCII is not coerced, a port, userinfo, a trailing dot or a trailing space is not
repaired) and what the 8-hex display form is not (a sole identifier). The cases were filed by the draft's author,
ShaoBao Li (Lee) of Aicent Stack, in issue 760 on this repository, from the family he
publishes:
[aicent-route-shard](https://github.com/Aicent-Stack/conformance/tree/main/candidates/aicent-route-shard).

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

For anyone who implements the derivation, or who writes a conformance check over it and wants
one that recomputes the address instead of comparing a string to a constant.

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-rttp-route-shard
python3 corpora/vectors-rttp-route-shard/check_vectors.py --verifier './verifier'
```

A verifier takes `record.json --json`, prints `{"decision": ..., "reason": ...}` and exits 0
for `conformant` and 1 for `nonconformant`. In the GitHub Action, set
`corpus: vectors-rttp-route-shard`.

None of this repository's own records carries an `rttp` address yet, so the corpus tests the
derivation itself and nothing downstream of it.

## What the cases force

A record lists what the client did with each authority it was given: the string it was
presented with, whether it refused, the exact string it hashed and the address it produced,
and how it identified the subject downstream. The reader recomputes the address with
`hashlib` and applies eight checks in order, naming the first that fails:
`contract_id_missing`, `contract_id_unknown`, `unicode_label_mapped`,
`noncanonical_authority_derived`, `canonical_authority_refused`,
`derivation_input_not_authority`, `route_shard_wrong` and `display_form_sole_identifier`.
Pairs share their facts and differ in one step: a checker that compares a derived string to a
constant, or that hashes the URI instead of the authority, fails exactly the wrong member of
each pair. Counts are in `MANIFEST.json`.

A conformant record reads `conformant` with reason `derivation_follows_source`.

The canonical authority is the one of section 4.4: `intent "." pillar "." root`, exactly three
dot-separated labels, each of one or more of `a-z`, `0-9` and `-` (the ABNF of section 4.1 of
-02). Section 4.2 adds that a URI carrying userinfo, a port, a query or a fragment is not
valid, and sections 1 and 2 of the draft say both schemes fail closed: non-conforming input
is rejected, never repaired. So a presented authority outside that form is refused; a client that
hashes it as given (`noncanonical_authority_derived`) or trims it first and hashes the rest
fails, and a client that refuses an authority inside that form fails
(`canonical_authority_refused`). Draft -03 adds a rule that a label begins with a letter or
digit, which the reader does not apply. `corpusreaders/testdata/route-shard-authorities.json`
lists the authorities (the empty label, two and four labels, `?`, `#`, `%`, a leading or inner
space, a tab, a newline, NUL and Unicode look-alikes) that both readers decide the same way.
Whether a trailing dot is in or out of section 4.1 has not been asked of the author; the
corpus reads the ABNF, where the root label cannot be empty.

Each member's `rule` names the sentence group it rests on:

| Rule | Draft text | What its members test |
| --- | --- | --- |
| `R-SHARD` | sections 4.4 and 7.2.1 | the address is the first 16 octets of the SHA-256 of the authority, including the example the draft prints |
| `R-ACTION-INDEPENDENT`, `R-AUTHORITY-ONLY` | section 4.4 | the scheme, `//` and any action take no part, so two actions on one authority give one address |
| `R-CANONICAL-FORM` | sections 4.2 and 4.4 | uppercase is refused and never lowercased, and non-ASCII is refused and never hashed as UTF-8 |
| `R-DELIMITERS` | sections 4.1, 4.2 and 4.4 | an authority with a port, userinfo, a trailing dot or a trailing space is not the canonical authority: a client refuses it and never hashes it as given or trims it first |
| `R-FULL-AUTHORITY` | section 4.4 | the whole `intent.pillar.root` is hashed, not the intent segment |
| `R-DISTINCT-AUTHORITIES` | section 9.1 | two authorities give two addresses, and the 8-hex display form is never the sole identifier |
| `R-A-LABEL` | sections 4.4 and 13 | an A-label typed as given derives an address; mapping a Unicode label to an A-label to accept it is the forbidden path |
| `envelope` | this repository | the record names the contract it is written against |

## The A-label pair

Section 13 says a client must not map a Unicode label to its ASCII form in order to accept it.
The A-label `f3b2a1c4.xn--pillr-0qa.example` is already lowercase US-ASCII, so typed as given
it is an ordinary authority and derives an address. Reaching the same string by mapping the
Unicode label of `RS-B07` is the forbidden path. The author confirmed this reading in issue
760: the derivation is pure computation over the authority bytes, and refusing every A-label
would turn it into a test of where the string came from, which the draft does not define. The
pair beside `RS-B07` is `conformant-a-label-typed-directly` and
`nonconformant-unicode-label-mapped-to-a-label`; they derive the same address and differ only
in the path. A third member, `nonconformant-a-label-typed-directly-refused`, scores the other
reading the question in the issue offered.

## Source and credit

Sixteen members carry the case id of the family (`RS-D01` to `RS-D03` and `RS-B01` to
`RS-B13`) in `source`, with the sentence of the draft each rests on; they are written for this
corpus from the facts the family states and are not copied. Two members rest on the author's
reading of 1 December 2026 in issue 760. Ten are written here, marked `own` in `source`: the
refused A-label, an address cut to 8 octets (the wrong truncation mutant of the family's own
`mutate.py`), and a refused and a derived member for each of a port, userinfo, a trailing dot
and a trailing space, which the draft's sections 4.1 and 4.2 decide and the sixteen do not
force. `MANIFEST.json` pins the retrieved text of the draft at sha256
`02491c5a59d1e7471be04e8e0d4933dfc22ce19f9b054ead0aa449d6b4485044` and records that every
quoted sentence reads the same in -03, except the ABNF line of the root label in 4.1 (sha256
`73470850daae844c51f281d6acf6d74419bb1b8c762270f1c411469c78cbc52c`). Each quoted sentence is
one sentence of the retrieved text with whitespace normalised and the draft's emphasis marks
(`*...*`) dropped. The family's sealed page
stays a citation: [aicent-route-shard](https://iqa.org/conformance/aicent-route-shard/).
The draft is Informational and published for the public record; it is not the agreed text of
any working group, and a later revision can change it.

## Registration

- URI: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/rttp-route-shard`,
  defined here. This repository mints the records and owns the record shape below.
- Envelope: a bare JSON record, not an in-toto Statement: `contractId` (the URI), `recordId`,
  `derivations` (one object per authority: `presented`, `path` as `typed` or
  `mapped_from_unicode_label`, `refused`, and when not refused `input` and `routeShard`) and
  optional `routing` (`identifier` as `full_hash` or `display_form`, and `displayForm`).
- Reader: `packaging/agent_evidence_vectors/routeshard.py`, standard library only.
- Second reader: `corpusreaders/routeshard.go`, standard library only, which `aee-verify` runs over the same members with the same eight checks in the same order.
- Regeneration: `python3 corpora/vectors-rttp-route-shard/gen_vectors.py` rewrites the cases
  and the manifest byte for byte, and recomputes every address with `hashlib` first.
- Tests: `corpora/vectors-rttp-route-shard/tests/test_corpus.py`.
