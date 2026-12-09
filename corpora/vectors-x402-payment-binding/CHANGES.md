# x402 payment binding suite changelog

The suite id `x402-payment-binding/v1` and the record schema `x402-payment-binding-record/v1`
do not change when a rule or a case is added: the unit of conformance is the pinned release
("Pin the exact version; conformant means passing that version's cases"). Every change below
keeps the verdict of every member of the release before it.

## 0.42.0: the lagging read, Transfer pairing and the per-finding verdict line

- Field: `binding.settlement.block_number`, optional, the block the record says carries its
  settlement. It counts only as a JSON integer from 0 to 2^63 - 1; JSON `null` is the field
  absent. `chain_read.head.number` is held to the same bound.
- Rule: `chain_read_behind_settlement`, settlement `indeterminate`, placed after
  `authorization_expired_unused` and before `authorization_not_yet_used`. It fires when the
  record names a block, no `AuthorizationUsed` of the bound asset was read and the state read
  does not say used, and the read is not shown to have reached that block (either number is
  not a valid block number, or the head is before it). It changes a reason, never a state: a
  lagging read that found nothing was already indeterminate.
- Pairing, stated in `profile.json`: only logs of the bound asset contract pair with the
  authorization. Both readers already applied it; the cases now hold it.
- Verdict line: `MANIFEST.json` declares `verdictLine`, the verdict-line/v2 shape (one
  `{state, reason}` per finding), so a verifier's corpus mode can state both verdicts of each
  member and `agent_evidence_vectors.verdictlines` can score them.
- Members added (11): `c-read-at-claimed-block-settled` and
  `c-second-token-transfer-in-settling-transaction` (accepted),
  `c-read-behind-claimed-block` and `c-read-at-claimed-block-not-found` (the lagging-read pair
  of x402-foundation/tsc#21), `c-read-behind-claimed-block-expired`,
  `c-read-behind-claimed-block-state-used`, `c-claimed-block-hex-string`,
  `c-read-head-without-number`, `c-claimed-block-past-int64`,
  `c-log-index-names-second-token-transfer` and `c-authorization-used-on-other-token`.
- Every one of the 21 members of 0.40.0 keeps its verdict, byte for byte; a test holds them
  as literal data.
