# Adjudication disagreement cases D1 and L1

Cases where `event_absence/v2` in agent-evidence-verify and the standalone finite checker in [Witnessability/witnessability-research](https://github.com/Witnessability/witnessability-research/tree/63104985e1ba7885e0ab49bb9b273c9c87989dfa) read the same records under declared binding and failure-domain assumptions. The exact checker, the C1 cases and the lost-binding candidate are Mikhail Sergeev's. The case table, with each assumption and the reason for each difference, is [docs/proposals/joint-case-table-wexp.md](../../docs/proposals/joint-case-table-wexp.md).

Every file under `inputs/`, and `MANIFEST.json`, `EXPECTED.json` and `CHECKER-PIN.json`, is written by `gen.py`; never edit them by hand.

```sh
python3 interop/adjudication-disagreement-d1/gen.py --check
uv run --no-project --python 3.13 --with agent-evidence-verify==0.5.1 python interop/adjudication-disagreement-d1/run.py
python3 interop/adjudication-disagreement-d1/run_checker.py --checker-root ../witnessability-research
python3 interop/adjudication-disagreement-d1/general_binding.py --checker-root ../witnessability-research
```

`general_binding.py` runs D1-01 and L1-01 through the checker a second time, with the uncertain binding declared as a binding group where the models above write it as a capture variant under identity binding, and each beside a control that declares no generators. It compares the results with `EXPECTED.json`. Where a case names its identity-binding counterpart there, it also runs both models on every record over their alphabets: with the labels under `forgetting` replaced, the two models must produce the same observations, each with the same verdict and the same compatible histories.

The records are synthetic. They establish neither authenticated identity or custody nor that an event occurred or capture was complete.
