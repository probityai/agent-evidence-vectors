# Tool-descriptor-digest vectors

Cases for `tool-descriptor-digest/v1`: one pin and one observation of an MCP tool
descriptor, each a profile, a digest and the descriptor the digest was computed from.
Public digests of the same descriptor do not agree on the fields they cover (title and
annotations in or out), on an absent member (omitted or the empty string), or on the
canonical bytes, so two honest producers can disagree about a descriptor that never changed.
The rule here is the one OWASP Agentic-Evidence
[issue 4](https://github.com/OWASP/Agentic-Evidence/issues/4) states and its maintainers took
into triage: a pin and an observation compare only when both carry a profile and the two
profiles are equal; where they differ the result is a gap, not a contradiction.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

For anyone who pins a tool descriptor and checks it later, or who maps descriptor evidence
between two projects, and wants a check that refuses to call an incomparable pair contradicted.

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-tool-descriptor-digest
python3 corpora/vectors-tool-descriptor-digest/check_vectors.py --verifier './verifier'
```

A verifier takes `record.json --json`, prints `{"decision": ..., "reason": ...}` and exits 0
for `match`, 1 for `contradicted`, 2 for `gap` and 3 for `refused`. In the GitHub Action, set
`corpus: vectors-tool-descriptor-digest`.

## The three profiles

A digest is `sha256-` and the base64 of the SHA-256 of the RFC 8785 bytes of the covered members.

| Profile | Covers | Absent member |
| --- | --- | --- |
| `name-description-inputschema.omit-absent.jcs` | name, description, inputSchema | omitted |
| `name-description-inputschema-outputschema.empty-description.jcs` | those and outputSchema | description becomes the empty string |
| `whole-descriptor.omit-absent.jcs` | every member except `_meta` | omitted |

## What is read

A record is one JSON text in UTF-8, nested at most 128 objects and arrays deep, with no
member named twice, no `NaN` or `Infinity` and no number past the range of a double. Anything
else gets no decision: the reference reader prints no object and exits 4. Member names are
read as spelled, so `Pin` is not `pin`.

A covered member admits a number whose value is an integer below 2^53 in magnitude, in any
notation: `100`, `100.0` and `1e2` are one number with the same RFC 8785 bytes. The value is
read exactly, never through a double, so `1.0000000000000000001` is not an integer. A token
whose decimal exponent (the exponent written less the digits after the point) is past 1,000,000
either way has no value here, zero included: `0e1000001` has no digest. A number no profile
covers is not read.

## What the cases force

The reader checks in order and names the first that fails:

1. `record_not_ijson`: a string anywhere in the record, member names included, holds a lone
   surrogate or a Unicode noncharacter (RFC 7493 section 2.1);
2. `contract_id_missing`;
3. `contract_id_unknown`;
4. `side_incomplete`: the pin or the observation is not an object with a `descriptor` object
   and a `digest` string, whether or not it names a profile;
5. `profile_unknown`: a `profile` member, where present, is not one of the three (`null`
   included);
6. `descriptor_not_canonicalizable`: a covered projection has no RFC 8785 form here;
7. `digest_not_recomputed`: the stated digest is not what the descriptor gives under the
   stated profile.

A record that passes is then compared. Equal profiles with different digests are
`contradicted` (`descriptor_changed`). A side with no `profile` member is a `gap`
(`profile_absent`), and two profiles that differ are a `gap` (`profiles_differ`), including
when the two digest strings happen to be equal. Equal profiles with equal digests are a
`match` (`descriptor_unchanged`), including when a member the profile does not cover changed. So `match` and
`contradicted` are said only of two digests that were each recomputed from a descriptor in the
record. One member carries property keys on both sides of the UTF-16 surrogate range, which
RFC 8785 sorts opposite to code point order.

Each case names the rule that decides it. The last column lists every reason a case under that
rule expects:

| Rule | What it holds | Reasons |
| --- | --- | --- |
| R-READ | A record is read as "What is read" says, and the checks above run in order on it, so a case can fail any of them first | `contract_id_missing`, `descriptor_not_canonicalizable`, `digest_not_recomputed`, `profile_absent`, `profile_unknown`, `record_not_ijson`, `side_incomplete` |
| R-ENVELOPE | The record names a contract id, and it is this corpus's (checks 2 and 3) | `contract_id_missing`, `contract_id_unknown` |
| R-PROFILES | A stated profile is one of the three (check 5) | `profile_unknown` |
| R-RECOMPUTE | Each side's digest is recomputed from its descriptor under its stated profile (checks 6 and 7) | `descriptor_not_canonicalizable`, `digest_not_recomputed` |
| R-JCS | The digest is over the RFC 8785 bytes, so key order and number notation follow RFC 8785 | `descriptor_unchanged` |
| R-COVERAGE | A profile's digest covers exactly the members its row names, and no other | `descriptor_changed`, `descriptor_unchanged`, `profiles_differ` |
| R-ABSENT | An absent covered member is handled as its profile's row says | `descriptor_unchanged`, `profiles_differ` |
| R-COMPARE | Two recomputed digests are compared as the paragraph above says | `descriptor_changed`, `descriptor_unchanged`, `profile_absent`, `profiles_differ` |

Each manifest row also declares what a verifier retains: each side's stated profile and whether
the two stated digests are equal (`digestsEqual`). A side with no `profile` member retains
`absent`, one whose profile is not a string retains `not-a-string`, and one whose profile is a
string that is not I-JSON text retains `not-ijson`, because readers do not hold such a string
alike (one decoder keeps a lone surrogate, another replaces it with U+FFFD). For the same
reason, two digests are equal only when both are I-JSON strings with the same code points.

Two members come from one recorded change in a published dataset of MCP tool-list changes
(Zenodo 10.5281/zenodo.23512760, change 5206, a server's tool list observed on 2026-09-28): one
tool whose description was rewritten, and the unchanged tool beside it. The change rewrote the
description of four of the five tools in the list. `source/histor-change-5206.json` holds both
tool lists exactly as the dataset serves them, and the generator checks that each list
reproduces its recorded set digest (SHA-256 of the RFC 8785 bytes of the tool list) before it
builds a member from it.

Counts are in `MANIFEST.json`.
