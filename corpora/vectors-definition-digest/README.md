# Definition digest and pin comparison

An MCP client that pins a tool, prompt or resource-template definition hashes something it received from `tools/list`, `prompts/list` or `resources/templates/list`, and later compares that hash with the definition a server serves. Which bytes it hashes decides what a user's approval covers. These cases state the digest, or the verdict of a comparison, for one rule the corpus recommends, and score three other rules in circulation on the same inputs, so a run measures an implementation against all of them.

## The recommended rule

`whole`: SHA-256 over the RFC 8785 form of the whole object as received, top-level `_meta` included. No member is dropped, no string is normalized or stripped, and a member the client's schema revision does not know stays in the preimage. A number that is not finite or has magnitude 2^53 or more gives no digest, because two RFC 8785 implementations need not agree on it. A pin compared against no digest is `not_established`, never `match`.

If a deployment must ignore a volatile `_meta` member, the rule this corpus recommends is an explicit, versioned list of excluded `_meta` paths, so every unlisted key stays pinned. Two contested pairs record the choice and are never scored: a gateway adding a top-level `_meta` member in transit, and a server bumping a revision stamp in `_meta`. `whole` reports both as `changed`; the other three rules report `match`. Whether either needs a fresh approval is a policy decision that belongs to the specification. A pin also does not replace the host enforcing `_meta.ui.visibility` on every listing.

## The rules scored

| Rule | Preimage |
| --- | --- |
| `whole` | RFC 8785 over the whole received object, top-level `_meta` included |
| `whole-minus-top-meta` | the same with the top-level `_meta` member removed; nested `_meta` kept |
| `six-field-list` | RFC 8785 over a label and the members `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations` (tools only) |
| `four-field-literal` | sorted-key JSON over `name`, `description`, `inputSchema`, `annotations` (prompts: `name`, `description`, `arguments`), number literals kept as written, no number-domain rule |

Each labelled pair says whether the definition really changed and why. A miss is a real change a rule reports as `match`; an alarm is no change reported as `changed`. The manifest lists both for every rule under `scores`, and `tests/test_corpus.py` recomputes them from the cases. `whole` has no miss and no alarm. `whole-minus-top-meta` misses the two MCP Apps cases, where `_meta.ui.visibility` widens from `["app"]` to `["model", "app"]` and `_meta.ui.resourceUri` is swapped. `six-field-list` also misses `execution` added or changed, `icons` swapped and an unknown member added. `four-field-literal` misses all of those plus `title` and `outputSchema`, and raises one false alarm: `10000` against `10000.0`, one number.

## Where the cases come from

| Class | Source |
| --- | --- |
| Members that come and go between revisions | The `Tool` definition in the [MCP schema](https://github.com/modelcontextprotocol/modelcontextprotocol/tree/main/schema): `execution` and `icons` are in 2025-11-25 and not in 2025-06-18, and 2026-07-28 drops `execution` again. A list of fields is complete for one revision only. |
| Top-level `_meta` that carries the definition | [MCP Apps](https://github.com/modelcontextprotocol/ext-apps) (specification 2026-01-26): `_meta.ui.resourceUri` names the UI rendered for the tool, and `_meta.ui.visibility` decides whether the host puts the tool in the agent's tool list. |
| Bytes the approval view does not show | Unicode TAG characters (U+E0000 to U+E007F) appended to a description, and a composed against a decomposed accent. Same glyphs, different code points. A digest must not normalize or strip either. |
| Number forms | RFC 8785 section 3.2.2.3: `10000` and `10000.0` are one number, and member names sort by UTF-16 code unit, so a supplementary-plane name sorts before U+FFFF. |
| Pin resolution over a listing | A listing whose last page names a `nextCursor` that was not followed, two definitions under the pinned name, and a rename: each is `not_established` or `absent`, never `match`. |

## The cases

Each case directory holds one `case.json`. A `digest` case holds one definition and expects `digest` with the `sha256:` value, or `no_digest` outside the number domain. A `pair` or `contested` case holds an approved and a served definition and expects `match`, `changed` or `not_established`. A `listing` case holds a pin (a name and the approved digest) and the pages of a listing, and expects `match`, `changed`, `absent` or `not_established`. Member order is kept as written, because one control reorders every member.

## Running it

```sh
python3 corpora/vectors-definition-digest/check_vectors.py                 # the reference reader
python3 corpora/vectors-definition-digest/check_vectors.py --verifier ./my-digest-check
aee-verify corpora/vectors-definition-digest                                # the Go reader
node corpora/vectors-definition-digest/check_node.mjs                      # plain Node, no package
python3 corpora/vectors-definition-digest/check_jcs_admit.py --probe "sh run.sh" --probe-dir interop/mcp-sdks/jcs-admit
```

A named verifier is called as `<verifier> <case-dir>/case.json --json`. It prints one JSON object with `decision` and `reason` and exits 0 for `digest` and `match`, 1 for `changed` and `absent`, 2 for `no_digest` and 75 for `not_established`.

Five paths compute the digests and agree on every case: the Python reader, whose serializer imports no JSON library for output; the Go reader; plain Node; the [rfc8785](https://pypi.org/project/rfc8785/) package; and the jcs-admit canonicalizer, which the last command runs through the probe in `interop/mcp-sdks/jcs-admit`. The jcs-admit path also holds the reader's number domain to the crate's I-JSON refusals, and `tests/test_corpus.py` shows it disagreeing on `10000` against `10000.0` when a canonicalizer keeps the number literal.

`tests/test_corpus.py` also runs a faulty reader for each defect class and requires it to fail the case that forces the rule: dropping the top-level `_meta`, hashing a list of fields, keeping insertion order, sorting by code point, having no number domain, keeping the number literal, normalizing strings, stripping TAG characters, trusting the first page of a listing and picking the first of two names. A class with no failing case is a missing case.

## What the cases are not

The definitions, names and URLs are synthetic. A digest is not a signature and says nothing about who wrote the definition; it says whether the bytes approved are the bytes served. Regenerate with `python3 corpora/vectors-definition-digest/gen_vectors.py`; never edit a case by hand.
