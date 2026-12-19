# UIBC crosswalk

UIBC seals a record so later checks give the same verdict. This page maps the checks a UIBC (bounded-lifecycle) receipt exercises to the corpora in this repository. It is a reading guide for someone who holds a UIBC receipt and wants the AEE corpus that asks the same question, not a claim that either format contains the other. All twelve vectors-* names below resolve in corpora/REGISTRY.toml on main.

| UIBC check area | Closest AEE corpus | Relationship | What UIBC adds |
| --- | --- | --- | --- |
| Identity / DID binding | [vectors-identity-binding](../corpora/vectors-identity-binding/README.md) | overlap | did:web resolution plus seal verification in one package |
| Agent Card receipt | [vectors-agent-card-receipt](../corpora/vectors-agent-card-receipt/README.md) | overlap | card digest and revocation list read in the same run |
| Delegation narrowing | [vectors-delegation-chain](../corpora/vectors-delegation-chain/README.md) | overlap | scope, audience and expiry checked per hop in one receipt |
| Delegator entitlement | [vectors-delegator-right](../corpora/vectors-delegator-right/README.md) | overlap | the parent's right to pass the operation on |
| Delegation lifecycle | [vectors-delegation-lifecycle](../corpora/vectors-delegation-lifecycle/README.md) | strong overlap | one end-to-end package across revoke, dispute, re-register and parent end |
| Revocation list | [vectors-revocation-list](../corpora/vectors-revocation-list/README.md) | overlap | revocation digest carried in the receipt |
| Status receipt binding | [vectors-status-receipt-binding](../corpora/vectors-status-receipt-binding/README.md) | overlap | status receipt referenced from the same package |
| Key in force at decision | [vectors-agent-identity-statement](../corpora/vectors-agent-identity-statement/README.md) | overlap | the decision instant is recorded, not inferred |
| Credential release | [vectors-credential-release](../corpora/vectors-credential-release/README.md) | overlap | release gated on the card receipt |
| Task completion | [vectors-done-receipt](../corpora/vectors-done-receipt/README.md) | partial | PASS reads as supported, FAIL as contradicted and INCONCLUSIVE as not_established. BLOCKED, SKIP and ERROR have no counterpart. |
| Evidence state | [vectors-evidence-state](../corpora/vectors-evidence-state/README.md) (ES0 to ES8) | partial | ES0 to ES8 say where one system's evidence stands and carry no PASS, FAIL or INCONCLUSIVE, so no verdict mapping is claimed. |
| Telemetry evidence | [vectors-telemetry-evidence](../corpora/vectors-telemetry-evidence/README.md) | partial | manifest digest over the delivered files (JCS over path and sha256) |

## Deliberate differences

1. AEE judges statement bytes; a UIBC receipt judges a run package. They are adjacent layers, not interchangeable.
2. UIBC's reason codes are coarser than AEE's condition codes; the mapping above is at the question level, not the code level.
3. UIBC adds competition operations (judge admission by negative control, BLOCKED scored as zero with a cure window, organizer-signed receipts). Those are out of scope for this repository and are not claimed here.

Corrections welcome; this page was written from the outside and may misread intent.
