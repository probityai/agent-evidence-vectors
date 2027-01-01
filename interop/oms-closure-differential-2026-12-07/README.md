# OMS closure differential, 7 Dec 2026

A differential run of the closure checker in `ossf/model-signing-spec` pull request 21 (`check.py` at `4130e3f`, unchanged)
against expectations written from the draft text before the run.

- `oms_closure_differential.py` builds the 31 cases and runs the reference functions of `check.py` over them.
- `count_cases.py` counts the draft's own 26 cases (all pass).
- `smoke-cases.json` and `smoke.log` are the smoke run; `run-out/` holds `results.json` and the run log.
- `run_on_box.sh` runs the script on a Linux host; `SHA256SUMS.tsv` lists the checksums of the run outputs.
- `pyproject.toml` pins what the script imports.

Result: 22 cases agree with the text, 5 disagree on names, 3 get no verdict from the checker, and 1 the text is silent about.
This folder carries no adapter-protocol set yet: turning the cases into a set that runs through `agent-evidence-verify`
against `model_signing` and the Go client is planned and not built.
