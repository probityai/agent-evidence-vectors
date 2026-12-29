# Recorded sets

Bytes recorded from a live run are a different kind of member from the
generated cases elsewhere in this repository. Nobody can regenerate them; what
anybody can check is that they are still the bytes their publisher released.
This corpus gives such sets a home and a check, and it is the check a
publisher's own CI can run against the directory it keeps.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

## The contract

A recorded set is a directory holding a `SHA256SUMS` file and the files it
lists. A checker answers `verified` with no codes, or `failed` with every code
below that applies:

| Code | The set draws it when |
| --- | --- |
| `sums-missing` | there is no `SHA256SUMS` |
| `sums-malformed` | a line is not `<64 lowercase hex><space><space or *><path>`, or the last line has no newline |
| `path-unsafe` | a listed path is absolute, empty, has `.` or `..` segments or a backslash, names the list itself, or repeats; or the set holds a symbolic link |
| `file-missing` | a listed file is absent |
| `digest-mismatch` | a listed file does not hash to its listed SHA-256 |
| `file-unlisted` | a file in the set is not listed |
| `sums-unpinned` | the list itself does not hash to the digest the manifest pins, so a file and its list edited together are still caught |
| `binding-malformed` | a declared binding names an unlisted file, an unknown type, or a timestamp proof whose header does not parse |
| `binding-mismatch` | a timestamp proof's header commits to bytes other than the named subject's |
| `anchor-mismatch` | an `opentimestamps-bitcoin-header` proof has no Bitcoin attestation at the held block's height committing to that header's Merkle root, or only a pending one |
| `anchor-not-after-seen` | the block height the subject says it saw is not below the anchoring block |
| `stated-after-anchor` | the time the subject states is later than the anchoring header's time plus 7200 seconds |

A leading `./` on a listed path is ignored. An `opentimestamps-file-digest`
binding reads only the OpenTimestamps header and the SHA-256 it commits to. An
`opentimestamps-bitcoin-header` binding also runs every operation of the proof
and holds the 80-byte header of the anchoring block, with its height and the
block id it must hash to. A `binding-malformed` also covers a held header that
does not hash to its id, a pointer the subject does not carry, and a held
header without its own proof of work: its SHA-256d must be at or under the
target its `nBits` encodes, and that target no easier than the network's limit
(mainnet, `0x1d00ffff`, unless the block declares `"network": "regtest"`, as
the synthetic members do). A self-consistent 80-byte header with no work is
therefore refused. The block's place on the chain with the most work is still a
trust input, so the binding says the proof commits to a header that carries its
own work and that the corpus holds, taken from the header view its publisher
recorded. The 7200
seconds are the allowance draft-gilda-audit-agent-audit-record gives an
OpenTimestamps time; its `R10` sits inside it and its `R11` one second past,
which is what the synthetic `anchor-intact` and `stated-after-anchor` members
mirror. Real header times show why the allowance is not the 300-second skew: in
the header view of `hs51-set2`, block 972547 came 3,792 seconds after block
972546.

**What a verified set says, and what it does not.** It says the retained bytes
match the digests their publisher listed. It says nothing about whether what
the bytes record, a payment, a budget, a settlement or a verdict, was right.

## Members

- `sets/<name>/` holds one recorded member: `bytes/` exactly as published,
  `SOURCE.json` with the repository, commit, path, contributor and the digests
  the publisher stated in public, and the publisher's licence beside the bytes.
  Material that belongs to other authors stays as pointers in `SOURCE.json`.
- `cases/<id>/` holds synthetic members, each one mutation away from an intact
  synthetic set, generated by `gen_vectors.py`. `INDEX.md` lists every member.

The first recorded member is `hs51-set2`: the companion log, its anchor and the
settlement of the horizon-shield pilot run of 2026-10-22, contributed by its
publisher in [issue 247](https://github.com/probityai/agent-evidence-vectors/issues/247).
Its checkpoint proof is checked against the headers of blocks 972551 and 972552
in its own `bundle.json`. `hs51-set2-acks` holds the trusted witness
acknowledgements of the same run with their complete OpenTimestamps proofs,
each checked against the held headers of both blocks it is attested in and
above the block it says it saw. `hs51-giskard09-acks` holds the four optional
acknowledgements of the same run by a witness whose key is outside the trust
configuration `d132fe72`; they sit under the publisher's own `SHA256SUMS` and are
checked the same way at block 972311, and they are not counted toward that
configuration's threshold. `vate-rb-receiving-captures` holds three runs of
Takao Sato's Revocation Boundary receiving example at his pinned commit: revocation before
acceptance, a commit observed after revocation, and an incomplete observation whose counts stay
unknown. Each case carries the Statement, the receiver's selection, the test plan, the observation
and his reader's report. `horizon-furui-day-2026-11-03` holds the two leaf envelopes of the
FURUI day record of 2026-11-03 and the runner keys, as Toshikatsu Oga's runner served them on its last day of keeping them; the leaf
hashes and the root recompute from them, and the runner signature and Bitcoin anchor are not checked.
`horizon-seki-day-2026-12-02` holds one day of his SEKI heartbeat, contributed in
[issue 857](https://github.com/probityai/agent-evidence-vectors/issues/857): the gateway answered a
paid call HTTP 402 before asking the door, so the answer carries no decision and no record, beside the
same day's admitted and refused calls with the door's signed records; it declares no bindings.
`horizon-seki-day-2026-12-02-ots` holds the same files with the two ledger batches that list the
door's records, each batch's OpenTimestamps proof, and the headers of blocks 978496 to 978556; the
bindings its publisher declared check each proof against the held header of block 978556.
`horizon-seki-day-2026-12-22-coverage` holds the first covered day with calls in it, contributed by
Toshikatsu Oga in [issue 995](https://github.com/probityai/agent-evidence-vectors/issues/995): the
gateway's hash-chained log of that day, its closed head, and two cases in the shape
`event_absence/v1` reads. The compare call was answered HTTP 400 and the log has no door line for it,
so the absence of a door decision reads `supported`; the report call was admitted, so the same claim
reads `contradicted`. The agent, the gateway and the door are run by one company, so the log is its
own account of itself, `self_reported` under `event_absence/v2`: the digests show the coverage
statement was not changed afterwards, not that it was true when it was written. The day's ledger
entry and its Bitcoin anchor, pending when the set was published, are not checked. A set lands as its own member when its
publisher released it in its own directory with its own `SHA256SUMS`, so a
check of each directory as its publisher keeps it stays exact.

## Two digests in the December 2 SEKI sets

In both sets, compare the retained `contract.json` file with its entry in
`SHA256SUMS`. Its SHA-256 starts with `5ce9dbcd`. The `contract_sha256`
field in `RUN.json` starts with `d9599ee0` because it covers the message
both parties signed. To reproduce that digest, remove `signatures` from
a copy of the contract, serialize it as canonical JSON and prefix those
bytes with `a2a-contract-v0` followed by a newline.

The [publisher's correction](https://github.com/probityai/agent-evidence-vectors/issues/995#issuecomment-8180913872)
clarifies the wording in the retained READMEs. The sets remain byte for
byte as published.

## Run it

```sh
pip install agent-evidence-vectors
agent-evidence-vectors recorded
agent-evidence-vectors recorded check path/to/set --member hs51-set2 --json
```

The first form judges this corpus. The second checks a directory you keep
against the list and bindings this corpus pins for a member, and exits 0 when
verified, 1 when not and 2 when it could not run. To add a set, open an issue
with the repository, commit and path; the set lands under `sets/` with its
`SOURCE.json`, and the generator refuses it unless every digest you stated
still matches.
