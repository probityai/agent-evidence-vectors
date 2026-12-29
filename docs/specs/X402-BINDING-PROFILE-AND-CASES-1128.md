# The x402 binding profile and cases: the lagging read, Transfer pairing and the per-finding verdict line

Contract file: `docs/specs/X402-BINDING-PROFILE-AND-CASES-1128.toml`. This page holds the decisions and their reasons; the TOML holds the paths the build may change, the attack rows and the proof tests. Every statement about today's code is read from `main` at 4fa0dc3de.

Sources: x402-foundation/tsc#21 comment 7167500525 (the lagging-read pair) and comment 7196828031 (an independent run that stated the pairing reading it had to infer); EIP-3009 at the commit `MANIFEST.json` pins (ethereum/ERCs 542e050, `ERCS/erc-3009.md`).

## D1. The lagging read

**What the readers do today.** Neither `packaging/agent_evidence_vectors/x402binding.py` nor `corpusreaders/x402binding.go` reads a block number. `binding.settlement` carries `network`, `transaction` and `log_index`. Every case already carries `chain_read.head.number` (gen_vectors.py writes it at lines 242 and 307), but no rule reads it; the rules read only `head.timestamp` and `head.finalized`. So a read taken from a node that has not reached the block a record names answers exactly as a read that reached it and found nothing.

**The field.** `binding.settlement.block_number`, optional: the block the record says carries the settlement. It is a claim about how far a read must reach, and only that. Logs in this record carry no block number, so the field is never compared with a log that was found; a record whose transaction is found settles or fails on the existing rules whatever block it names.

**Valid values.** `block_number` and `chain_read.head.number` count only as JSON integers from 0 to 2^63 - 1 (9223372036854775807). A string (decimal or `0x` hex), a fraction, an exponent form, a boolean, a negative number or a number past 2^63 - 1 is not a valid block number. JSON `null` is the same as the field being absent. Both readers apply the same bound, so Go's 64-bit parse and Python's unbounded integers agree on every input.

**The rule.** `chain_read_behind_settlement`, state `indeterminate`. It fires when all three hold:

1. the record names a block (`binding.settlement.block_number` present and not null);
2. no `AuthorizationUsed` log of the bound asset for the payer and nonce was read, and `chain_read.authorization_state` does not say `used: true` for them;
3. the read is not shown to have reached that block: either value is not a valid block number, or `chain_read.head.number` is less than `block_number`.

A head at the claimed block (`head.number == block_number`) has reached it. When the rule does not fire, the existing not-found rules decide.

**Its place.** `SETTLEMENT_CHECKS` becomes, in order: `authorization_not_identified`, `no_chain_read`, `chain_read_failed`, `chain_read_not_bound_network`, `authorization_canceled`, `authorization_expired_unused`, **`chain_read_behind_settlement`**, `authorization_not_yet_used`, `authorization_use_not_read`, `transaction_did_not_use_authorization`, `transaction_carries_more_than_one_transfer`, `transfer_not_authorization_terms`.

Why there:

- **After the read-quality rules.** No read, a failed read and a read of another network say nothing about any block. Their reasons stay first.
- **After `authorization_canceled`.** A cancellation that was read is a fact about the chain. EIP-3009 gives one nonce one fate, used or canceled, so the authorization cannot settle in a later block. A lagging read does not weaken that.
- **After `authorization_expired_unused`.** This rule is the only path that turns an unused authorization into `contradicted`, the outcome XFuel-Lab's comment warns about. It rests on a state read, not on a missing event: `authorizationState(payer, nonce)` is false at a finalized head whose time is at or past `validBefore`. Three facts make it hold for every later block, including one the record names beyond the head. First, a block's timestamp never decreases along the canonical chain. Second, a finalized head is not reorganised away. Third, EIP-3009 makes the transfer revert unless `block.timestamp < validBefore` (`ERCS/erc-3009.md` at 542e050: line 89 defines `validBefore` as "The time before which this is valid", and the reference implementation at line 438 has `require(now < validBefore, "EIP3009: authorization is expired")`). A block after such a head cannot carry the settlement, so `contradicted` is the true answer even when the read lags.
- **Before `authorization_not_yet_used` and `authorization_use_not_read`.** These are the answers that mean "not found". The rule now stands in front of them: a read that does not reach the claimed block cannot report that the settlement is absent.

**What changes in an answer.** In today's table every not-found path that remains is already `indeterminate`. The rule therefore changes a reason, never a state: `authorization_not_yet_used` or `authorization_use_not_read` becomes `chain_read_behind_settlement` when the read lags. That separates "this read found nothing yet" from "this read could not have found it". The one not-found rule that ends in `contradicted` is immune to lag, by the argument above.

**A state read that says used.** If `authorization_state` reads `used: true` and no `AuthorizationUsed` log was read, the read reached the use, so lag is not the explanation. Condition 2 leaves `authorization_use_not_read` to decide.

**/v1 or /v2: the suite stays `x402-payment-binding/v1`, and the record stays `x402-payment-binding-record/v1`.**

- The field is optional, and the rule cannot fire without it. No member of the 0.40.0 corpus carries it, so all 21 keep their verdict byte for byte. The build records the 21 verdicts before the change and holds them in a test.
- No published schema closes `binding.settlement`. The record schema is named, not defined (`git grep x402-payment-binding-record` finds only the generator, the manifest, the index and the cases). Giving meaning to a field that had none changes no answer to a record that was in the contract.
- The unit of conformance is the pinned release (README: "Pin the exact version; conformant means passing that version's cases"). This suite already added cases and rules inside /v1, in 0.38.0 and 0.39.0. The repository's precedent for a changed contract under a fixed suite id is `corpora/vectors-credential-release/CHANGES.md`.
- A /v2 would make a second suite id for a contract in which no /v1 record changes its verdict. It would also strand the independent run reported on tsc#21 for no difference in any answer.

The suite gains `corpora/vectors-x402-payment-binding/CHANGES.md` with an entry for the release that carries this change. The entry names the field, the rule, its place, the new codes and the members added, and says that every 0.40.0 member keeps its verdict.

**The sentence for `profile.json`'s note.** `profile.json` is generated by `gen_vectors.py`, so the sentence goes there, never into the JSON by hand. The `map` key for `binding.settlement` becomes "settlement reference: network, transaction, log index, block number". The `chain_read.head` key becomes "the head the read was taken at (number and time), and whether it is final". The note gains:

> A record may name the block that carries its settlement (binding.settlement.block_number, an integer). A read whose head has not reached that block, or whose head number is missing, cannot say the settlement is absent: unless the authorization was read as used or canceled, or expired unused at a finalized head, the settlement is indeterminate with chain_read_behind_settlement. At or past the block, the not-found rules decide. The field is optional and the suite stays x402-payment-binding/v1: a record that names no block is judged as before.

## D2. Transfer pairing: a case and a sentence, not a reader change

Confirmed on the code. With no log index, both readers pair only Transfer logs of the bound asset. Python's `_asset_logs` (x402binding.py line 131) filters `chain_read.logs` by event and by `address` equal to `binding.authorization.asset`, falling back to `offer.accepted.asset`. Go's `xbAssetLogs` (x402binding.go line 127) does the same. `_identified_transfer`, `_transfer_count` and `_event_for` all go through that filter, as do their Go twins. So a second token's Transfer in the settling transaction is neither counted nor paired. The same filter scopes `AuthorizationUsed` and `AuthorizationCanceled` to the bound asset's contract.

With a log index, `_identified_transfer` looks it up among all logs of the transaction. The terms check (`_transfer_not_terms`) then requires that log's `address` to be the bound asset. A log index that names a second token's Transfer is therefore `contradicted` with `transfer_not_authorization_terms`. No log position is ever used to pair.

The sentence for `profile.json`'s note (through `gen_vectors.py`):

> Pairing a Transfer with its authorization: only logs emitted by the bound asset contract count, for AuthorizationUsed, AuthorizationCanceled and Transfer alike. With no log index, the settling transaction must carry exactly one Transfer of the bound asset; a Transfer of any other token in it is ignored. A log index names one log of the transaction, and it must be a Transfer of the bound asset on the authorization's terms. No verifier pairs logs by their position.

## D3. The per-finding verdict line: verdict-line/v2, published beside v1

**Why v1 cannot carry this suite.** `vectors/verdict-line.schema.json` (v1) allows one `verdict` (`accept`, `reject`, `not-applicable` or `error`) with one `reason` and `additionalProperties: false`. A member of this suite has two findings, and each finding is one of four states with its own reason. `verdictlines.load_corpus` at 4fa0dc3de refuses the binding corpus ("the member states no expected verdict or decision"). No verifier's corpus mode can state its answers, and no agreement check can score them.

**The shape.** The identifier is the corpus site address `https://probityai.github.io/agent-evidence-vectors` followed by `/schema/verdict-line/v2` (written here in two parts because the page exists only once the build item below adds the schema file). Its one source is `spec/schemas/verdict-line-v2.schema.json`, which the site build publishes from `spec/schemas/`. It is a JSON Schema 2020-12 object with `additionalProperties: false` at every level:

- `schema`: the v2 identifier (const).
- `suite`, `corpusDigest`, `vector`, `verifier {name, version}`: as in v1.
- `outcome`: `answered`, `not-applicable` or `error`.
- `reason`: a non-empty string, required when `outcome` is `not-applicable` or `error`, and absent when it is `answered` (the reasons live in the findings).
- `findings`: required when `outcome` is `answered`, absent otherwise. It is an object with at least one property. Each property name matches `^[a-z][a-z0-9_]*$`, and each value is exactly `{state, reason}`: `state` is one of `verified`, `contradicted`, `indeterminate`, `not_evaluated`, and `reason` is a non-empty string matching `^[a-z][a-z0-9_]*$`.

A binding line looks like this (`<site>` stands for the site address above):

```json
{"corpusDigest":"<64 hex>","findings":{"authorization":{"reason":"authorization_identified","state":"verified"},"settlement":{"reason":"authorization_not_yet_used","state":"indeterminate"}},"outcome":"answered","schema":"<site>/schema/verdict-line/v2","suite":"x402-payment-binding/v1","vector":"c-authorization-not-yet-used","verifier":{"name":"...","version":"..."}}
```

**How a manifest declares it.** The binding `MANIFEST.json` gains a top-level member, written by `gen_vectors.py`:

```json
"verdictLine": {"schema": "<site>/schema/verdict-line/v2", "findings": ["authorization", "settlement"], "states": ["verified", "contradicted", "indeterminate", "not_evaluated"]}
```

`corpusDigest` covers `vectors` only, so this member does not change the digest. The shape is declared, never inferred from the `expected` keys, so a misspelt finding in one member is refused instead of read as a new finding.

**How `verdictlines.py` reads it.**

- `load_corpus`: when the manifest declares a v2 `verdictLine`, every member's `expected` must have exactly the declared finding names, each `{state, reason}`, with a declared state and a non-empty reason. Otherwise the loader raises `CorpusError` naming the member. The member's expectation is that exact findings map. A manifest that names an unknown `verdictLine.schema` is refused by name. The existing v1 shapes (`expected.verdict`, `expected.decision`) load as before.
- `validate_line` dispatches on `schema`: v1 lines are checked against v1, v2 lines against v2, and any other identifier is refused.
- `check`: an answered line must use the shape its suite declares. On a suite that declares v2, an answered v1 line (`accept` or `reject`) is refused, because it cannot state two findings. On a suite with no v2 declaration, a v2 `answered` line is refused. A `not-applicable` or `error` line is valid in either schema on any suite, because it carries no answer, so whatever shape is chosen it cannot misstate one. This keeps the lines that agent-evidence-verify 0.12.0 and Go `aee-verify -verdict-lines` print today for this suite (v1 `not-applicable`, `suite-not-implemented`) countable and still never a pass.
- Scoring a v2 answered line: the findings must equal the expectation exactly, state and reason for every finding. Both are normative here, as they are in the suite's own checker (`x402binding.check` compares the whole `expected` object). Reason parity counts a match only when every finding matches.
- `agree`: for v2 members, the comparison key is the findings map in canonical JSON (keys sorted), so two verifiers agree on a member only when every finding's state and reason agree. v1 members keep `verdict` as the key.
- `make_line` gains a v2 form (`findings=`), and `dumps` is unchanged.

**Producers in this repository.** They answer the binding suite with v2 lines from their own readers: the Python rail (`packaging/run_vectors.py corpus_verdict_lines`) through `x402binding.decide`, and Go `aee-verify -verdict-lines` (`corpusreaders/verdictlines.go`) through `xbDecide`. Two readers then answer every member, and `agree` compares them: the second-reader proof of the new rule.

**The join suite stays refused.** `vectors-x402-evidence-join` (three outcomes, `decision: accepted`) keeps its named `CorpusError`. Its line shape is decided with its evaluated-requirements contract (the evaluated-list requirement list of the x402 working group's issue 21), which will declare its own `verdictLine` against v2. This item builds no join reading.

**Publishing.** v2 is added to `release/intake/vectors.intake.json` with that file's own tool, as v1 is. It gets a `spec/schemas/COUNTS.toml` row and samples under `spec/schemas/samples/verdict-line-v2/`: at least two positive lines (answered, not-applicable) and the negatives `answered-without-findings`, `findings-on-not-applicable`, `unknown-state`, `padded-state`, `finding-with-extra-member` and `reason-on-answered`. The site build publishes the page from `spec/schemas/` with no other change (`docs/site/build.py` `schema_documents`), and `scripts/test_site_navigation.py` counts it.

## D4. One `$id`, one content (found while designing D3)

Two files carry the v1 identifier `.../schema/verdict-line/v1`, and they disagree:

- `vectors/verdict-line.schema.json` is the one `verdictlines.py` enforces and the release intake pins. It has `additionalProperties: false`, a `verdict` enum and `result` as a string on accept only.
- `spec/schemas/verdict-line-v1.schema.json` is the one the site publishes at the `$id`. It has `additionalProperties: true`, `verdict` as any string and `result` as any value.

So the published contract is looser than the one the checker holds verifiers to. The build makes the strict document the single v1 content in both places: one file is the source and the other is identical, regenerated or checked, whichever the intake tool supports. It then adds a test: every `$id` found under `spec/schemas/` and `vectors/` has exactly one content, which fixes the class for every schema, v2 included. The v1 samples and the COUNTS row are re-recorded with the COUNTS tool. A v1 sample that the strict schema now refuses is a finding of this item, never a reason to loosen the schema.

## D5. README "Run it"

The corpus README runs `python corpora/vectors-x402-payment-binding/check_vectors.py` after `pip install agent-evidence-vectors`, but the installed package ships no `check_vectors.py` at that path. The block becomes `python -m agent_evidence_vectors.x402binding`, and `--verifier` is used the same way. A test runs the README's command against the installed module's entry point and requires the `answered N of N cases` line.

## D6. Members added

| id | binding and read | authorization | settlement | twin |
| --- | --- | --- | --- | --- |
| c-read-behind-claimed-block | block 30000001, head 30000000 (not final, before validBefore), no Used log, state unused | verified | indeterminate `chain_read_behind_settlement` | c-read-at-claimed-block-settled |
| c-read-at-claimed-block-not-found | same record, head 30000001 | verified | indeterminate `authorization_not_yet_used` | c-read-at-claimed-block-settled |
| c-read-at-claimed-block-settled | block equal to head, Used and one asset Transfer read | verified | verified `transfer_identified` | (accepted) |
| c-read-behind-claimed-block-expired | block past a finalized head at or past validBefore, state unused | verified | contradicted `authorization_expired_unused` | c-read-at-claimed-block-settled |
| c-read-behind-claimed-block-state-used | head behind, state `used: true`, no Used log | verified | indeterminate `authorization_use_not_read` | c-read-at-claimed-block-settled |
| c-claimed-block-hex-string | block `"0x1c9c380"` (the head's own number as hex), otherwise as c-read-behind-claimed-block | verified | indeterminate `chain_read_behind_settlement` | c-read-at-claimed-block-settled |
| c-read-head-without-number | block named, head has no number, otherwise as c-read-behind-claimed-block | verified | indeterminate `chain_read_behind_settlement` | c-read-at-claimed-block-settled |
| c-claimed-block-past-int64 | block and head both 9223372036854775808 (one past the bound), otherwise as c-read-behind-claimed-block; a reader that skips the bound sees them equal and answers `authorization_not_yet_used` | verified | indeterminate `chain_read_behind_settlement` | c-read-at-claimed-block-settled |
| c-second-token-transfer-in-settling-transaction | no log index; the settling transaction carries a second token's Transfer with the same from, to and value, listed before the asset's | verified | verified `transfer_identified` | (accepted) |
| c-log-index-names-second-token-transfer | the log index names that second token's Transfer | verified | contradicted `transfer_not_authorization_terms` | c-second-token-transfer-in-settling-transaction |
| c-authorization-used-on-other-token | an AuthorizationUsed with the same payer and nonce, emitted by another contract; state not read | verified | indeterminate `authorization_use_not_read` | c-confirmed-single-transfer |

Generated files outside the corpus that embed its digest, counts or rules (release digests and intake files, the reference coverage status, the corpus reader reference and guides) are regenerated with their tools in the same commit; they are in `touches`.

The first two are XFuel-Lab's pair: one record, read behind the claimed block and read at it. Each member's `rationale` in `MANIFEST.json` cites its source, and the 21 members of 0.40.0 are unchanged.

## Out of scope

The x402-evidence-join requirement list (the evaluated list that the x402 working group tracks in its issue 21), agent-evidence-verify's reader port and corpus mode (its own spec in that repository), and the tsc#21 reply. The vectors release that carries this change is 0.42.0 (0.41.0 was cut before the build); the release workflow cuts it after the build lands, and CHANGES.md names it.
