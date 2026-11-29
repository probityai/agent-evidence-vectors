# Crosswalk: UIBC receipts ↔ AEE corpora

Status: proposal. This page maps the checks a UIBC (bounded-lifecycle) receipt exercises to the corpora in this repository. It is not a claim that either format contains the other; it is a reading guide for people who hold a UIBC receipt and want to know which AEE corpus covers the same question.

| UIBC check area | Closest AEE corpus | Relationship | What UIBC adds |
| --- | --- | --- | --- |
| Identity / DID binding | `vectors-identity-binding` | overlap | did:web resolution plus seal verification in one package |
| Agent Card receipt | `vectors-agent-card-receipt` | overlap | card digest + revocation list read in the same run |
| Delegation narrowing | `vectors-delegation-chain` | overlap | scope, audience, expiry checked per hop in one receipt |
| Delegator entitlement | `vectors-delegator-right` | overlap | the parent's right to pass the operation on |
| Delegation lifecycle | `vectors-delegation-lifecycle` | strong overlap | one end-to-end package across revoke, dispute, re-register, parent end |
| Revocation list | `vectors-revocation-list` | overlap | revocation digest carried in the receipt |
| Status receipt binding | `vectors-status-receipt-binding` | overlap | status receipt referenced from the same package |
| Key-in-force at decision | `vectors-agent-identity-statement` | overlap | the decision instant is recorded, not inferred |
| Credential release | `vectors-credential-release` | overlap | release gated on card receipt |
| Task completion | `vectors-done-receipt` | partial | completion is not conflated with safety |
| Evidence state | `vectors-evidence-state` (ES0–ES8) | partial | UIBC uses a smaller vocabulary: PASS / FAIL / INCONCLUSIVE / BLOCKED / SKIP / ERROR |
| Telemetry evidence | `vectors-telemetry-evidence` | partial | manifest digest over the delivered files (JCS over (path, sha256)) |

## Deliberate differences

1. AEE judges statement bytes; a UIBC receipt judges a run package. They are adjacent layers, not interchangeable.
2. UIBC's reason codes are coarser than AEE's condition codes; the mapping above is at the question level, not the code level.
3. UIBC adds competition operations (judge admission by negative control, BLOCKED scored as zero with a cure window, organizer-signed receipts). Those are out of scope for this repository and are not claimed here.

## How this could be used

- If you hold a UIBC receipt, the table names the AEE corpus that asks the same question.
- If you maintain an AEE corpus, the third column says what a competition-grade receipt adds on top.

Corrections welcome; this page was written from the outside and may misread intent.
