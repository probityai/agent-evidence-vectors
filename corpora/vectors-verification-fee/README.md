# vectors-verification-fee

Cases for `verification-fee/v1`: a facilitator that runs a verification (a policy or identity check) before it lets a payment through, and charges the payer a separate fee for that check, judged from its own log of one merchant payment.

For: x402 facilitators and resource servers that charge for a check, payers and auditors who reconcile what such a facilitator took, and verifiers of payment evidence records.

`gen_vectors.py` writes every case, `MANIFEST.json`, `INDEX.md` and `profile.json`. The manifest pins the published facilitator contract the rules come from by URL, SHA-256 and line range; that contract is a Developer Preview and says so.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

## Run it

```bash
pip install agent-evidence-vectors
python corpora/vectors-verification-fee/check_vectors.py
```

It prints `answered N of N cases`. Add `--verifier "/path/to/verifier"` to judge them with your own.

## Verifier contract

`<verifier> <case-dir>/case.json --json` prints one JSON object, `{"decision": "accepted", "reason": "verification_fee_holds"}` or `{"decision": "rejected", "reason": "<code>"}`, and exits 0 for accepted and 1 for rejected. The reason is the first rule that fires, in the order of `agent_evidence_vectors.verificationfee.CHECKS`.

## What the fee is for

The fee pays for a completed verification. It settles on either terminal outcome, `approved` or `rejected`, and on no other: not `pending`, `timeout` or `error`, and not `not_run`, a verdict the facilitator never asked for because it refused first. The merchant payment settles only on `approved`, and access is granted only on `approved` with the merchant payment and any required fee settled.

## What binds the fee

| Binding | Compared | Refused when |
| --- | --- | --- |
| the quote the facilitator fetched itself | fetched at or after the verification request it serves, and not after the next verification's request | missing (`fee_without_quote`), older than the request or newer than the next one (`fee_quote_not_fresh`) |
| the caller-supplied fee requirement | network (after mapping a v1 name to CAIP-2; only an EVM chain: the eip155 namespace with the chain id in base 10, 1 to 19 digits, no leading zero, the grammar an EIP-3009 authorization is signed under; any other namespace or spelling is `record_malformed`, in the merchant requirement too), asset contract, payee, base-unit amount, each against the quote | any one differs (`fee_network_not_quoted`, `fee_asset_not_quoted`, `fee_payee_not_quoted`, `fee_amount_not_quoted`) |
| the payer's fee authorization | pays the requirement's payee its amount | it pays another address or value (`fee_authorization_not_requirement`) |
| the payer | the fee authorization's signer (`from`) against the merchant authorization's, without regard to hex letter case (source line 3497: the payer signs the merchant authorization and a separate verification-fee authorization) | a proceeded fee authorization is signed by another address (`fee_payer_not_merchant_payer`) |
| independence | network, asset contract, payer and nonce | the fee authorization is the merchant authorization (`fee_authorization_is_merchant_authorization`), or one fee authorization or settlement transaction pays for two verifications (`fee_authorization_reused`) |

The binding rules judge an attempt only once the facilitator relied on its fee leg: it asked for a verdict, attempted the fee settlement or granted access. A facilitator that refuses a bad requirement before asking for any verdict has done what the binding is for, and the corpus accepts that record.

## Decisions the source leaves open

- **A refusal before the verdict.** The source returns an invalid response without a verdict when the quote is missing or does not bind the requirement. The record names this outcome `not_run`.
- **Fresh.** The source re-fetches the quote during verification. Here a quote is fresh when it was fetched at or after the request it serves and not after the next verification's request, so the quote served with the 402 response is not. Timestamps are whole seconds: a quote fetched up to a second before its request reads as fetched in the same second, and counts as fresh.
- **A completed check whose fee was never attempted** is refused (`terminal_outcome_fee_not_attempted`): the source settles the fee on either terminal outcome.
- **Amounts** are canonical base-unit integer strings, no decimal point, no leading zero and at most 78 digits, so a string reading and an integer reading agree and no length reaches an interpreter's own integer limit.
- **Strict JSON.** A record repeats no member, holds no `NaN` or `Infinity` and holds no more than 512 arrays and objects open at once; anything else is `record_malformed`. Past 512 levels, whether a parser reads the record would depend on its interpreter's stack. Timestamps name a second from year 0001.
- **A record that can be read two ways** (a repeated member, a value outside a closed set, attempts out of time order) is refused before anything is compared.

## Cases

`INDEX.md` lists every case with its decision, reason and twin; each case's `rationale` in `MANIFEST.json` says what it tests. Every rejected case names the accepted case it is one change away from.

## The checker is held to its rules

`mutation_check.py` switches each rule off alone; the corpus must catch every such mutant, and no accepted case may depend on a rule being absent. The tests also run verifiers that read the fee as gated like the merchant payment, judge a fee leg the facilitator never relied on, compare addresses as strings or require a quote strictly later than its request, and require the corpus to fail each.

## What it does not test

The fixtures are synthetic. Signatures are not verified and no chain is read: whether an authorization was signed by its payer, or a settlement transaction carries the transfer it names, is [vectors-x402-payment-binding](../vectors-x402-payment-binding/); whether the payer's agent was allowed to pay at all is [vectors-agent-payment-mandate](../vectors-agent-payment-mandate/). How the quote's price is set is out of scope.
