# What did the reviewer approve?

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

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
