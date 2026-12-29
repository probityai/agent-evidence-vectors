# Did the approved write change, or did the file change later?

A reviewer approves a draft. If the tool writes the final path instead, the
reader needs a permit covering that path before dispatch. If the tool writes
the approved draft and an observer later sees different bytes, the original
write keeps its verdict.

Run this [proposed profile](PROFILE.md) from the repository root with Python
and its standard library.

```sh
python3 corpora/vectors-file-execution-join/check_vectors.py
python3 packaging/run_vectors.py --corpus vectors-file-execution-join --report report.json
```

| Record under `cases/` | Original join | Later file | Overall claim |
|---|---|---|---|
| `original` | Authorized | Unobserved | Allow |
| `rewrite-without-permit` | Unauthorized | Unassessed | Deny |
| `rewrite-authorized` | Authorized by the new decision | Unobserved | Allow |
| `later-same` | Authorized | Same when read | Allow |
| `later-different` | Authorized | Different when read | Deny continued consistency |
| `observation-damaged` | Authorized | Invalid evidence | Deny continued consistency |
| `result-preimage-changed` | Unverified | Unassessed | Deny |

See [the index](INDEX.md) for the derived counts and [the manifest](MANIFEST.json)
for every expected field and the rule and source behind each member. Inputs are
synthetic. Each case carries one attempt. The checker cannot establish global
uniqueness, that a write actually occurred or who changed a file afterward.

## Compare another reader

Pass `--verifier` with a command to either invocation. The command receives
`<case-dir>/record.json --json` and writes one JSON object containing
`decision`, `reason`, `join` and `later`. Exit 0 means allow and exit 1
means deny. The comparison checks every field and the process status.
The reference reader accepts the same arguments for a single record.

For an [Evidence run](../../.github/ISSUE_TEMPLATE/evidence-run.yml), pin
the reader revision, corpus commit and digest. Retain the command, input
hashes, unedited answers, exit statuses and comparison report. State which
answers were visible beforehand. Keep another reader's native codes beside
any explicit mapping. A fixture replay alone cannot attest a live write.

## Rebuild and credit

Run `python3 corpora/vectors-file-execution-join/gen_vectors.py` to rebuild
the records, index and manifest. The digest covers the compact sorted JSON
manifest without `corpusDigest`, after checking membership, file hashes and
the profile digest. The [tests](tests/test_filejoin.py) include repaired
twins and an unrelated failure that must still fail comparison.

[giskard09](https://github.com/giskard09/argentum-core/tree/bc9449bff7efa956f38510504a2c4fed6237e009/examples/conformance/execution-join-ref)
supplied the producer specification and source cases. The [shared case table](https://github.com/probityai/probityai.github.io/blob/89cab5211b88452c64903c7da800298355bc50e5/atlas/examples/request-effect-join/CASE-TABLE.md)
and [astrogilda’s case description](https://github.com/probityai/agent-evidence-vectors/issues/350)
motivate this proposed profile. Each `sourceCase` names the exact table row or
upstream fixture that inspired the synthetic record. For a local extension,
`localChange` states how we varied that scenario. These changes and the
checker are our own. A match here does not imply a run of the producer’s
original fixtures.
The [separate decision-bound output comparison](https://github.com/probityai/agent-evidence-vectors/issues/349#issuecomment-6701735849)
by ogasurfproject-jpg concerns other inputs. No result from that comparison
is attributed to this suite.
