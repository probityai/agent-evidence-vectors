# Attestation-envelope vectors

Cases for `attestation-envelope/v1`: one 128-octet iqa attestation envelope, read from its
octets and judged against section 7.2 of draft-li-rttp-iqa-addressing-03 (RTTP and IQA
addressing). The frame has fixed offsets, a closed set of four standing values, and an
attestation that is the HMAC-SHA256 of the whole frame with its own field zeroed. The draft's
author, ShaoBao Li (Lee) of Aicent Stack, filed most of the cases in
[issue 962](https://github.com/probityai/agent-evidence-vectors/issues/962), from the published
family
[aicent-ae128-fail-closed](https://github.com/Aicent-Stack/conformance/tree/main/candidates/aicent-ae128-fail-closed).
The members whose `source` in the manifest starts with `own` or is `envelope` were written here.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

For anyone who parses or issues the envelope, and wants a check that tells a malformed frame
from a rewritten one.

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-attestation-envelope
python3 corpora/vectors-attestation-envelope/check_vectors.py --verifier './verifier'
```

A verifier takes `record.json --json`, prints `{"decision": ..., "reason": ...}` and exits 0
for `accept` and 1 for `reject`. In the GitHub Action, set
`corpus: vectors-attestation-envelope`.

## What the cases force

The reader follows the section's own numbered procedure and names the first check that fails:

| Step | Reasons, in order |
| --- | --- |
| the record | `contract_id_missing`, `contract_id_unknown`, `record_malformed` |
| (1) the layout | `length_not_128`, `magic_unknown`, `version_unknown`, `algorithm_not_hmac_sha256`, `flags_nonzero`, `organ_not_ascii`, `standing_outside_set`, `reserved_nonzero`, `extension_nonzero` |
| (2) the lease | `lease_expired` |
| (3) the attestation | `attestation_mismatch` |

A frame that passes them all reads `accept` with reason `frame_accepted`. As the section says,
that means the bytes are well-formed and authenticate; relying on the answer is the consumer's
decision. Counts are in `MANIFEST.json`.

| Rule | Draft text | What its members test |
| --- | --- | --- |
| `R-REPRODUCE` | section 7.2.1 | the published frame, rebuilt from its printed parameters, is accepted |
| `R-PARSE-FAIL-CLOSED` | sections 7 and 7.2, step (1) | one wrong field at a time is refused; for the flags and the organ tag, also when the attestation is computed over the wrong frame and verifies |
| `R-HMAC-COVERS-FRAME` | section 7.2, the canonical rule | a changed organ, nonce, standing, lease, subject or attestation is refused |
| `R-STANDING-SET` | section 7.2, the standing byte | ghost, probation and genesis are accepted when attested, so a comparison with the published frame fails |
| `R-LEASE` | section 7.2, step (2) | a frame read after its lease ended is refused |
| `envelope` | this repository | the record names its contract and says when the frame was read |

## Two readers, and how independent they are

The family comes with its author's own checker. The frame reader here,
`packaging/agent_evidence_vectors/ae128frame.py`, and its Go counterpart,
`corpusreaders/ae128frame.go`, were written from the draft's text alone (section 6.1 in part, the
opening of section 7, and sections 7.2 and 7.2.1), in a working session that had that text and
nothing else: no case, no expected verdict and no other checker. Their verdicts on the family's
frames were recorded before the family's expected verdicts and its checker were opened. The session
that ran them had seen, in the issue, which edit each case makes and how many cases fall in each
group; it passed on only the text and the function signatures. The two readers have one origin, so
they are one reading of the text in two languages, not two.

The two sides agree on the verdict of every family case and on the field each refusal names. The
family names a parse result and a verification result; `attestation_mismatch` here is its parse
`accept` with verification `fail`, and every step (1) reason is its parse `reject` with the reason
of the same field.

## Points the text leaves open

No member rests on any of these. The reader's choice is stated so another reader can differ
knowingly.

- **The lease instant.** Step (2) refuses a lease "earlier than the current time", so the instant
  itself is fresh. Section 6.1 calls that boundary a deployment convention and asks for it to be
  declared; this reader declares the lease instant fresh.
- **Order inside step (1).** The reader takes the order the text lists. The family's checker reads
  the organ tag last. The two name different reasons only for a frame with more than one wrong
  field, and no member has two.
- **No key for the organ.** The text says the key is "carried by the verifier" and not what follows
  when it is absent. The frame reader refuses with `organ_key_not_carried`. This corpus applies the
  one published test key to every frame; a verifier that looks keys up by organ tag refuses
  `reject-organ-rewritten` for the missing key instead.
- **US-ASCII.** The organ is "exactly 8 octets of US-ASCII", read as 0x00 to 0x7F, so control
  characters pass.
- **Replay.** Refusing a repeated organ and nonce within a lease is a SHOULD that needs memory
  across frames. The reader leaves it to the caller.

## Source and credit

Twenty-one members carry the family's case id (`AE-P01`, `AE-N01` to `AE-N13`, `AE-T01` to
`AE-T07`) in `source`, with the sentence of the draft each rests on. The generator builds each
frame from the parameters of section 7.2.1 and the edit the family states, and stops unless the
result is the frame the family publishes; `MANIFEST.json` pins the family's commit. The attestation
of `AE-T07` comes from a key the family does not state, so its octets are carried as published.
Seven members are written here, marked `own` or `envelope` in `source`: the three other standing
values, a lease that ended, and three records that are not well-formed.

`MANIFEST.json` pins the draft's retrieved text at sha256
`73470850daae844c51f281d6acf6d74419bb1b8c762270f1c411469c78cbc52c`, the revision its author
confirmed in [issue 585](https://github.com/probityai/agent-evidence-vectors/issues/585). The
family was first written against -02, where the flags and organ checks rested on the field table
alone; -03 lists both in step (1). Revision -04, posted on 20 December 2026, says it changes no
byte of the envelope and keeps the procedure, and adds that step (2) is omitted for a sealed
record, which no member here is. Read against steps (1) to (4) of -04, the family's twenty-one
cases give the same verdicts. The pin stays on -03, as the author asked in issue 962, and the
author keeps two of the points above, the order inside step (1) and the missing organ key, for a
future revision. The draft is Informational and published for the public record; it is not the
agreed text of any working group, and a later revision can change it.

## Registration

- URI: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/attestation-envelope`. The
  frame and its rules are the draft's; this repository owns the record around the frame.
- Envelope: a bare JSON record, not an in-toto Statement: `contractId` (the URI), `recordId`,
  `frame` (the octets as lowercase hex) and `readAt` (the receiver's clock when it read the frame,
  a JSON integer of Unix seconds). It carries no key: the key stays with the verifier.
- Reader: `packaging/agent_evidence_vectors/attestationenvelope.py`, around `ae128frame.py`,
  standard library only.
- Second reader: `corpusreaders/attestationenvelope.go`, around `ae128frame.go`, standard library
  only, which `aee-verify` runs over the same members. Both read the edge records of
  `corpusreaders/testdata/attestation-envelope-records.json`.
- Regeneration: `python3 corpora/vectors-attestation-envelope/gen_vectors.py` rewrites the cases
  and the manifest byte for byte.
- Tests: `corpora/vectors-attestation-envelope/tests/test_corpus.py`.
