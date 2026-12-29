# What did the reviewer approve?

A refund request says “Refund $50” but proposes a $5,000 payment.
The reviewer must see the requested amount and who wrote the explanation.
A denial alone cannot show that either detail was available.

In these examples every action field, including the operation, must be visible
for a yes to count. Only the refund postal address may be redacted.

Run the proposed [approval visibility profile](PROFILE.md) from this checkout.

```sh
go run ./cmd/aee-verify corpora/vectors-approval-visibility
python packaging/run_vectors.py --corpus vectors-approval-visibility
python packaging/run_vectors.py --corpus vectors-approval-visibility --verifier './reader'
```

The [case descriptions](https://github.com/agentbaseline/agentbaseline/issues/41#issuecomment-8178426522)
are by Christian Munoz, Keel. This proposed profile uses synthetic data and
a policy specific to each example. It tests neither a live interface nor
whether a service executed a particular action.

## Implement a reader

The runner invokes `./reader path/to/record.json --json`. The input separates
the proposed action, facts from independent sources, the requester’s words,
the review policy, withheld fields and the reviewer’s response.
Write a JSON object to standard output and exit 0 for `allow` or 1 for `deny`.
The [manifest](MANIFEST.json) shows the normalized fields. The comparison
includes each observation, the decision, whether the response counted and
the constraint on submissions. Return all four fields, including explicit
JSON nulls for unassessed values. Omitting a field fails the comparison.

Compare the refunds for payment `pay_1843`. When the amount is withheld,
the reviewer’s yes cannot authorize it. When only the postal address is
hidden, the same yes counts. A reader that always denies fails that case.
