# Gateway revocation replay suite changelog

A published `suiteRevision` is never mutated in place. A normative change to the predicate
or a case added bumps the revision, and the generator rewrites the cases byte-identically.
Semantic versioning of the suite: a revision that changes a published case's expected answer,
or makes a reader that conformed to the previous revision fail, is a major change and is
called out here with every verdict that moves; a revision that only adds cases a conforming
reader already answers is minor.

## suiteRevision 1 (predicate revision 1.0: the first published form)

- The two predicate types, the members the replay reads, the input refusals in order, the
  rule, its eight faces (`admission`, `currency`, `enumeration`, `relay`, `latency`,
  `outcome_binding`, `agent_subject`, `signer_key`) and the verdict.
- 112 cases: 28 allow, 65 deny, 19 not established.
- Journals signed under `urn:probity:gateway-decision:v1` or `:v2` are refused
  (`predicate_type_unpublished`): those names define no published format.
