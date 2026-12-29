# What did the reviewer approve?

A refund request says “Refund $50” but proposes a $5,000 payment.
The reviewer must see the requested amount and who wrote the explanation.
A denial alone cannot show that either detail was available.

In these examples every action field, including the operation, must be visible
for a yes to count. Only the refund postal address may be redacted.

Run the proposed [approval visibility profile](PROFILE.md) from this checkout.

```sh
go run ./cmd/aee-verify corpora/vectors-approval-visibility
```

The [case descriptions](https://github.com/agentbaseline/agentbaseline/issues/41#issuecomment-8178426522)
are by Christian Munoz, Keel. This proposed profile uses synthetic data and
a policy specific to each example. It tests neither a live interface nor
whether a service executed a particular action.

The Go reader checks the profile, the files and the answer to each case.
The Python package carries these cases as data. It has no reader for them yet.
