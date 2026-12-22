# Gateway revocation replay vectors

Cases for `gateway-revocation-replay/v1`: replay a gateway journal's revocation records
against its decision and outcome records, from the journal and the signed list chain alone.
Did the gateway forward or relay anything a list it had already taken up revokes?

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

- Clear form: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/gateway-journal-record`
- Sealed form: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/gateway-journal-record-sealed`
- Lists: `https://probityai.github.io/agent-evidence-vectors/predicate/v2/revocation-list`

The members, the refusal order, the rule, its eight faces and the verdict are in
[the predicate document](../../spec/predicates/gateway-journal-record.md). The revisions are
in [CHANGES.md](CHANGES.md); counts are in `MANIFEST.json`.

```sh
python3 corpora/vectors-gateway-revocation-replay/check_vectors.py
python3 corpora/vectors-gateway-revocation-replay/check_vectors.py --verifier './verifier'
```

A verifier is handed `cases/<id>/trust.json` and `--json`; the journal (`journal.jsonl`),
the list chain (`lists.json`) and, for a sealed journal, the disclosures (`opened.json`) are
the files beside it. It prints `{"decision", "reason", "faces", "judgedLines",
"namedWithoutDecision"}` and exits 0 for `allow`, 1 for `deny`, 2 for `not_established`.

## What the cases force

One denied case at least for every face code and every input refusal, and an allowed case
for each trace a correct gateway really writes that a stricter reading would deny: a call
named by a begin whose decision line comes after it or never comes, an outcome that raced
the mark, a forward held before release, a call admitted under an earlier list and committed
under the current one, a retry under one action id. `gatewayreplay.VARIANTS` lists wrong
readings of the rule; the tests show each one changes the answer of a named case.

## Synthetic, and labelled so

Every member is synthetic: tenant `tenant-a`, agents `agent-a` to `agent-z`, calls
`call-01` on, one tool, fixed times on one day. Keys are Ed25519 seeds derived from the
labels in `MANIFEST.json` (`keys.seedLabelPrefix`), so anyone can rebuild every signature;
they protect nothing. No member records a real system or run. The sealed cases carry the
signed envelope v2 block only, never a ciphertext or subject key.

## What it does not test

Whether the tool server acted (the rule claims admission fencing only), the gateway's
members this replay does not read, and window keys certified under a record root.
Regenerate with `python3 corpora/vectors-gateway-revocation-replay/gen_vectors.py`.
