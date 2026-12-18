# SEKI heartbeat, day 2026-12-02: a gateway answer with no decision and no record

Once a day the SEKI heartbeat (`../../heartbeat.py`) has our own agent call HORIZON SHIELD's own paid tool through the
gateway (hs-gateway). For each call that reaches it, the door (hs-seki-door) decides under the contract in `contract.json`
and signs its decision, and the ledger anchors the door's records in Bitcoin. Principal, agent, gateway and door are all
The HORIZONs Co., Ltd., and the tickets carry no monetary value: this is a demonstration, not an arm's-length agreement
(`RUN.json` says so in its `note`). The files here are copies, byte for byte, of the day's files under
`../../runs/2026-12-02/`, with the contract and the door's public key from the same repository.

## What happened

The run started at 2026-12-02T16:51:46Z with a balance of 60 tickets (`balance_before` in `RUN.json`).

| Call | Price | Balance before | Answer | Door's decision | Door's record |
| --- | --- | --- | --- | --- | --- |
| report | 20 | 60 | HTTP 200 | admit | `admission_report.json` (`cdfbfeb2…`), execution record `execution_report.json` (`aa028f4a…`) |
| audit | 30 | 40 | HTTP 403 | refuse, `prohibited_action` | `admission_audit.json` (`19c0cecf…`) |
| compare | 50 | 40 | HTTP 402 | none | none |
| compare, scene `mismatch` | 50 | 40 | HTTP 400 `content_mismatch` | none | none |

The contract prohibits audit and compare (`grant.prohibited_actions`), so at the door compare would have been refused with
a signed record, as the run expected: its `result` reads "NOT as expected: compare: HTTP 403; compare: the door named its
signed record (decision refuse)". Instead the gateway answered HTTP 402. The balance, 40 after report spent 20, was under
compare's price of 50, so the gateway answered before asking the door. The answer carries no decision and no record, and
nothing was spent.

## Why this answer is hard to read

The gateway also answers 402 after the door has admitted a call, when spending the tickets fails, and that answer carries
no decision and no record either. From the answer alone the two cannot be told apart. Only the balance before the call can,
and here `RUN.json`'s own numbers give it: 60 less the 20 report spent is 40, under 50. The day's settlement settles report
and audit only and lists compare under `calls_not_in_settlement` with that reason (`SETTLED.json`); a 402 whose price the
balance covered would have left the day unsettled until a person looked, since that call may have been admitted. Of the 56 heartbeat days
from 2026-10-10 to 2026-12-06, this is the only 402, and the kind after admission has not occurred.

The `mismatch` call is the gateway's other answer before the door. Since 2026-11-08 the agent sends compare once a day with
a body payload that differs from the content it declares, and the gateway refuses it 400 `content_mismatch` before asking
the door, with no decision and no record. No request file is kept for it; its `request_sha256` is in `RUN.json`.

## Files

- `RUN.json`: the agent's own account of the day: each call's status, the decision and record digests it was given, and
  the balance before the run.
- `request_report.json`, `request_audit.json`, `request_compare.json`: the signed requests the agent sent; their SHA-256
  are the `request_sha256` values in `RUN.json`.
- `admission_report.json`, `admission_audit.json`: the door's signed decisions; their SHA-256 are the `record_sha256`
  values in `RUN.json`. `execution_report.json` is the execution record of report (`execution_sha256`).
- `admission_report.anchored.json`, `admission_audit.anchored.json`, `execution_report.anchored.json`: the same records
  with their Bitcoin anchor (block 978556), composed from the ledger's batch bytes and OpenTimestamps proofs.
- `settlement.json`, `SETTLED.json`: the settlement of the day (verdict `within_grant`, status `final`).
- `contract.json`: the contract the day ran under (SHA-256 `d9599ee0…`, `contract_sha256` in `RUN.json`).
- `seki-door.json`: the door's public key, the key `RUN.json` names in `door_public_key_ed25519_b64`.

## What can be recomputed, and what cannot

The SHA-256 links between the files, and the 40 under 50, need nothing but SHA-256 and the numbers in `RUN.json`. The door's
Ed25519 signatures check under `seki-door.json` (the heartbeat checked both at run time), and the anchors recompute with
`anchor_compose.py` and a header view, as `SETTLED.json`'s `recompute` describes.

These files do not show what the gateway's 402 answer said beyond its status, which only `RUN.json`, the agent's own
account, records; they do not show that the door was never asked, only that no decision on compare reached the agent or the
settlement; and they say nothing about whether the door's decisions were right. A check against `SHA256SUMS` says only that
these are the bytes listed there.
