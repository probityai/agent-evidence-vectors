# Predicate type: Declared Input Inventory

Type URI: https://probityai.github.io/agent-evidence-vectors/predicate/v1/declared-input-inventory

Version: 0.1.0

Predicate Name: Declared Input Inventory

> Status: PROPOSAL DRAFT, contributed from outside the maintainer group in
> response to the invitation in
> [agent-evidence-vectors#1008](../../issues/1008) ("please describe it
> here" / "please send the field sketch"). The maintainer-side fix in #1010
> removed the `unconsumed` state from the packaging derivation with or
> without grounds, because "a refusal can come from the pin and not from the
> check never reading the file". This predicate proposes the evidence shape
> under which `unconsumed` can be *shown* rather than assumed, as a sibling
> to `observed-effect`, not a change to it. The maintainer group owns the
> naming, scoping and any promotion path; this document is the sketch in
> their format, offered for adoption, amendment or rejection.

## Purpose

Makes "file F was never read by check C on run R" a **shown** state instead
of an assumption, using two independent witnesses:

1. the **check's declared input inventory** — the files check C names as
   inputs, with digests pinned;
2. an **external run trace** — the reads actually observed on run R by a
   profiler outside the check, with a completeness claim carried as data.

`observed-effect` answers "did the swap change the verdict?" — an unchanged
result is `no-observed-effect` and nothing more. It cannot distinguish
"F was read but the verdict is invariant under the swap" from "F was never
read at all". This predicate attaches the missing distinction, and it
inherits observed-effect's core discipline: the evidence comes from a
vantage the observed party does not control. The check saying "I only read
these files" is a claim; the trace is the independent counter-party.

## Scope discipline (binding)

"Never read" attaches to the pair **(check, run)** — never to the file
globally, never to runs that were not traced, and never retroactively. A
later run reproducing the result evidences the later run; it cannot fill a
gap in the original run's read history. This is the same temporal
limitation the #1008 control case names.

## Record fields (additive)

```jsonc
{
  "checkInventory": {
    "checkId": "<identifier of check C>",
    "declaredInputs": [
      { "path": "<path>", "digest": "<pinned sha256>" }
    ]
  },
  "runTrace": {
    "runId": "<identifier of traced run R>",
    "reads": [ { "path": "<path>" } ],
    "completeness": "complete" | "partial",
    "traceSource": { "kind": "profiler", "identity": "<name@version>" }
  }
}
```

The inventory and the trace are independent witnesses. The inventory is
what the check *claims* to read; the trace is what the run *actually* read,
observed from below the check. Neither alone establishes anything about
the other.

## Derived states (four-valued on the traced run)

Given the deterministic re-run reproduces the unchanged result, exactly one
state applies:

| State | Establishes | Requires |
| --- | --- | --- |
| `consumed` | the swap reached the verdict | inherited from `observed-effect` (result changed) |
| `no-observed-effect` | F was read; verdict unchanged under the swap | trace shows a read of F |
| `unconsumed` (shown) | F was never read by C on R | `F` is in no check's `declaredInputs`, trace `completeness: complete`, trace reads confined to the declared inputs, each declared digest recomputes |
| `read-history-unknown` | the read history for this (check, run) is not established | the trace's completeness claim is contradicted or unsupported — see control below |

Nothing silently defaults. A run whose trace is missing or partial stays
`read-history-unknown`, which is `no-observed-effect`'s honest twin — not a
fourth verdict dressed as a green one.

## The control case (why this predicate exists)

The check reads A; the profiler fails to record that read. The trace says
`completeness: complete` but `reads` omits A. The correct outcome is
`read-history-unknown` for that (check, run) — and reproducing the result
on a later run cannot fill the gap *in the original*.

This control is what keeps `completeness: complete` from becoming
self-attestation: the completeness claim is a field carried by a witness
that can be wrong, so it is data, not truth. Detection options in practice:
run the trace twice (two profilers, or profiler plus an audit hook) and
diff; a divergence demotes completeness to `partial`. The trace records
profiler identity and version so a bad-witness failure is diagnosable
rather than mysterious.

**Control case required.** Any corpus implementing this predicate must
carry the trace-miss control alongside the shown case. A member set with
only the happy path cannot tell a verifier that recomputes over the
trace from one that trusts the completeness field.

## The inventory-wrong case (fail loud)

Trace shows a read of F; F is not in any check's declared inputs. That is a
record inconsistency — the check's declared inputs are falsified by the
run — and it is a refusal, not a relabel: the record asserts an inventory
the run contradicts.

## Composition with `observed-effect`

`observed-effect` runs first: swap-and-re-pin yields `consumed` or
`no-observed-effect` for the artifacts it mutates. This predicate then
attaches, for the unchanged artifacts, exactly one of:
`unconsumed` (shown, with the full four-clause requirement above),
`read-history-unknown` (trace incomplete or contradicted), or
`inventory-wrong` refusal. The packaging derivation in #1010 already
emits `no-observed-effect` for unchanged results; this predicate adds the
layer that decides what the absence of an observed effect *means*.

The `declaredInputs` slot split follows the same
declared / written / recomputed separation the W3C v0.1 record for
intake artifacts already uses.

## Out of scope

- Proving reads for runs that were not traced (no retroactive inference).
- Global statements about a file ("F is never read anywhere").
- Trusting the check's own report of its reads: the check is the observed
  party; the trace is the evidence.

## Attribution

Contribution by Guigui Wang (Correctover), from the discussion in
[agent-evidence-vectors#1008](../../issues/1008). The maintainer-side
insight that a refusal can come from the pin rather than the check (#1010)
is what forced the four-valued split; the temporal limitation ("a later
run can't fill the original gap") is the maintainer's framing of the
control case.

Signed-off-by: Guigui Wang <wangguigui@correctover.com>
