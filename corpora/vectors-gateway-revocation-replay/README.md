# Gateway revocation replay vectors

Cases for `gateway-revocation-replay/v1`: replay a gateway journal's revocation records
against its decision and outcome records, from the journal and the signed list chain alone.
Did the gateway forward or relay anything a list it had already taken up revokes?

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
