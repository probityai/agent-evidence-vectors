# Payment chain join vectors

Cases for `payment-chain-join/v1`: the four records of one agent payment, checked as a
chain. An approval says what the agent may pay. An execution receipt says what it paid. A
settlement record says what the two parties report moved. An outcome record says what the
settling party finally did with the payment. Each record passes the check its own draft
defines, and the records can still contradict each other: 150 EUR paid under an approval
for 120 EUR, a settlement for another amount, an outcome in another currency, a record that
answers another payment. No record owns the check across them. This corpus is that check,
written as cases with expected answers.

The case came from the SCITT common-layer discussion: one 120 EUR agent payment run from the
approval to the dispute outcome, each record passing its own draft's checker. The corpus
pins both readings that appeared in the thread: 150 EUR paid under a 120 EUR approval is
refused (`reject-payment-exceeds-approval`), and 120 EUR paid under a 150 EUR limit is
accepted (`allow-payment-under-the-limit`).

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square)](https://github.com/probityai/probity)

For anyone who writes or reads the approval, settlement or outcome records of an agent
payment and wants a reader that holds them to each other.

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-payment-chain-join
python3 corpora/vectors-payment-chain-join/check_vectors.py --verifier './verifier'
```

A verifier takes `record.json --json`, prints `{"decision": ..., "reason": ...}` and exits 0
for `allow`, 1 for `deny`. The Action runs the same corpus in CI with `corpus:
vectors-payment-chain-join`, and `agent-evidence-verify` is the reference checker it runs
beside yours.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

## What the cases force

The checks, in order: `contract_id_missing`, `contract_id_unknown`, `record_invalid` (a
record fails its own terms, so the chain is not judged), `link_digest_mismatch` (a record
cites another by a digest that is not the one in the chain), `subject_mismatch` (another
payment, or a payee the approval did not name), `currency_mismatch`,
`execution_exceeds_approval`, `settlement_amount_differs` (the terms leg or the payer's
observed amount is not the amount the receipt says was paid), `outcome_amount_differs`, the
three order checks `execution_before_approval`, `settlement_before_execution` and
`outcome_before_settlement`, and `outcome_not_proven` (a chain that claims `settled` with no
outcome record). A chain that passes every check is `allow` with the reason `chain_consistent`, and so is a chain with no outcome record that claims `not_established`, since it claims nothing the missing record would have to show (`packaging/agent_evidence_vectors/paymentchainjoin.py`, `ALLOWED_REASON`). The controls keep a verifier from denying everything: the consistent 120 EUR
chain, a payment under a higher limit, a settlement whose payee received less than the payer
sent because of a stated receive fee, the same amount written at two scales, a partially
settled outcome, and a chain with no outcome that claims nothing. Counts are in
`MANIFEST.json`.

Every refused case except the envelope cases and `reject-settlement-fee-does-not-add-up`
holds each of its records valid on its own terms, which the tests assert: only a join fails.

## Where the fields come from

The record shapes are this corpus's neutral form of the drafts' own fields, with amounts as
`{value, assetCode, assetScale}` as in the settlement draft. The approval corresponds to the
approval of the audit record and its approval-binding contract. The execution receipt
corresponds to an execution receipt. The settlement is the terms, payer-observed and
payee-observed legs of `draft-mih-agent-settlement-records-00`, with its amount rule (the
payer's amount equals the payee's received amount plus its receive fee, exactly, with no
tolerance). The outcome record follows the member names of the outcome-record section
offered to the SCITT thread on 5 December. A digest here is the SHA-256 of the cited record
with its keys sorted and no whitespace; whether a real chain digests the statement as
registered is the common layer's open question about exact bytes.

## Synthetic, and labelled so

Every member is synthetic. Parties, orders and amounts are fixed labelled values, and no
member records a real payment.

## What it does not test

Signatures, keys and registration: each record is taken as already verified, and this corpus
judges only the joins. The order checks read the signers' own times, which prove order only
when a Transparency Service signed it. Cumulative spending under a delegated limit, which
Section 5.9 of the audit record covers (see `vectors-agent-audit-record`). Whether the money
moved on the rail. A refused or reversed outcome set against a settled settlement, refunds,
and settlement statuses other than `settled`; those are outside this revision. Regenerate
with `python3 corpora/vectors-payment-chain-join/gen_vectors.py`.
