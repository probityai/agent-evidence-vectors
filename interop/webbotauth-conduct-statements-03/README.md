# Conduct-statement cases for draft-mckenna-webbotauth-collection-attestation-03

Test cases for the Certifier role and two of the open questions in
[Attested Conduct for Anonymous Web Data Collection](https://datatracker.ietf.org/doc/draft-mckenna-webbotauth-collection-attestation/)
(S. McKenna, revision 03, 24 November 2026). They were written after the author agreed that cases be
posted in public, and are offered to her for correction first. Nothing here changes the draft.

Each member is one small record set, and `MANIFEST.json` gives for each the section it tests, the
requirement level the draft states, a verbatim quotation, and the verdict a reader must reach. The
verdicts were written from the draft's text in `gen_vectors.py`; `verifier.py` is a separate reader,
and `check_vectors.py` fails when the two disagree or when a quotation is not in the pinned text
under `source/`.

## What the draft fixes and what it leaves open

The draft defines no wire format, so the record shape below is this corpus's own and is not part of
the draft. A member is `{policy, statements, corroboration?, appraisal?}`:

- `policy` is the Certifier's published policy: `maxCeilingPerMin`, `reactionSecondsMax`,
  `tolerancePercent` and `policyVersion`.
- `statements` are the collector's Conduct Statements for one site over one interval: a keyed
  `siteRef`, an `epoch`, request counts and rates, the rate `ceilingPerMin`, and `events`. An event
  records an overload or refusal signal, the paths in use with their vendor and whether each was
  affected, the classification the collector gave it, the rates before and after, and any reroute.
- `corroboration` is a site or witness statement of what it observed, in one of the draft's two
  candidate modes for Open Question 1: matched by a shared per-interval `pseudonym`, or aggregate
  only.
- `appraisal` is the Certifier's record of which statements and which policy version it relied on.

Signatures, the transparency log and the key derivation of Section 6.3.1 are outside these cases;
every member is read as if its signatures had verified.

## Three kinds of outcome

| Verdict | Meaning |
| --- | --- |
| `reject` | a requirement is broken, or the mechanical check Section 6.3 names fails; `code` names the first failing check |
| `accept` | every MUST holds; `flags` lists each SHOULD the member does not meet |
| `indeterminate` | the draft leaves the question open (Section 9); `code` names the reading, and no reject code is invented |

The level in the manifest says how firm the source sentence is. `MUST` rows are the draft's only
binding statements here: the keyed site reference (Section 10), non-equivocation (R3), and the
rerouting rule that closes Section 6.3. `SHOULD` rows become flags, never rejects. `check` rows are
the re-runnable tests Section 6.3 lists (ceiling within policy, rate under the ceiling, back-off
after each overload signal); the draft does not call them MUST, and a reject on such a row is that
check failing, not a protocol violation. `reading` rows are the Open Question 1 and 5 cases. They
record what the text says today and move when the draft does.

The boundary cases are the ones a reader gets wrong most easily: a rate exactly at the ceiling, a
reaction exactly at the policy bound, corroboration exactly at the tolerance, a reroute whose total
rate is unchanged, and three paths of one vendor, which Section 6.1.1 counts as one.

## Run it

```sh
uv run python interop/webbotauth-conduct-statements-03/gen_vectors.py     # rebuild, byte-identical
uv run python interop/webbotauth-conduct-statements-03/check_vectors.py   # judge and check quotations
```

To score your own reader, run it over each `members/<id>.json` and compare with `MANIFEST.json`.

`agent-evidence-verify` has no conduct-statement reader yet, so it does not judge these members; the
reference reader here does. Adding the reader to `agent-evidence-verify` is what lets its Action
run these cases as its reference stage.

The draft text under `source/` is the Internet-Draft as published, unchanged; its SHA-256 is in
`MANIFEST.json`.
