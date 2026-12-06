"""Run D1-01 and L1-01 under a declared binding group and compare.

    python3 interop/adjudication-disagreement-d1/general_binding.py --checker-root wr [--out DIR]

``wr`` is the clone run_checker.py uses: Witnessability/witnessability-research at the
commit in CHECKER-PIN.json. The pin and manifest checks are those of run_checker.py.

run_checker.py runs the cases under identity binding, where an uncertain binding is a
capture variant: two histories are given one record. Here D1-01 and L1-01 keep a
distinct record for each history and declare the uncertainty as a binding group, one
generator that swaps the labels the observation cannot tell apart (semantics
``finite-joint-group-1``, standalone/CONTRACT.md in the checker). Each has a control
that declares no generators, which fixes the binding.

For each case under ``general_binding`` in EXPECTED.json the script compares the
checker's result on the recorded observation with the expected one. Where the case
names an identity-binding case under ``same_as``, it also runs both models on every
record over their alphabets. With the labels under ``forgetting`` replaced, the two
models must produce the same observations, each with the same verdict and the same
compatible histories, and the recorded observation must be read as the recorded
observation of the other case.

Python 3.12 or newer. With --out, each report is written in full to DIR/<case>.json
and the record-by-record comparison to DIR/<case>.observations.json.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import subprocess
import sys
import tempfile
from typing import Any

from run_checker import HERE, check

INPUTS = os.path.join(HERE, "inputs", "checker")


def load(kind: str, case: str) -> Any:
    with open(os.path.join(INPUTS, kind, f"{case}.json"), encoding="utf-8") as fh:
        return json.load(fh)


def pin(value: object) -> str:
    """The checker's pin: SHA-256 of its canonical encoding (standalone/CONTRACT.md)."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def evaluate(root: str, case: str, record: str, expected: str) -> tuple[int, dict]:
    """One ``evaluate-record`` call on the case's model, as run_checker.py makes it."""
    env = dict(os.environ, PYTHONPATH=os.path.join(root, "standalone", "src"))
    done = subprocess.run(
        [sys.executable, "-B", "-m", "witnessability_checker", "evaluate-record",
         "--model", os.path.join(INPUTS, "models", f"{case}.json"),
         "--policy", os.path.join(INPUTS, "checker-policy.json"),
         "--expected", expected, "--record", record,
         "--scope", "raw", "--max-work", "2000000"],
        capture_output=True, text=True, check=False, env=env)
    parsed = json.loads(done.stdout) if done.stdout.strip() else {"stderr": done.stderr}
    return done.returncode, parsed


def observations(root: str, case: str, scratch: str) -> dict[tuple[str, ...], dict]:
    """The checker's result for every record over the alphabets that some history produces."""
    pins = load("expected-pins", case)
    paths = {name: os.path.join(scratch, f"{name}.json") for name in ("record", "expected")}
    found: dict[tuple[str, ...], dict] = {}
    for record in itertools.product(*load("models", case)["model"]["alphabets"]):
        values = {"record": list(record), "expected": {**pins, "record": pin(list(record))}}
        for name, value in values.items():
            with open(paths[name], "w", encoding="utf-8") as fh:
                json.dump(value, fh)
        code, report = evaluate(root, case, paths["record"], paths["expected"])
        if code != 0:
            raise SystemExit(f"{case} {list(record)}: exit {code} {report}")
        if report["result"]["verdict"] != "OUTSIDE_MODEL":
            found[record] = report["result"]
    return found


def match(root: str, case: str, same_as: dict, scratch: str) -> list[dict]:
    """One row per observation of either model: how the other model reads it, and both results."""
    other, forgetting = same_as["case"], same_as["forgetting"]
    domains = load("models", case)["model"]["domains"]
    if load("models", other)["model"]["domains"] != domains:
        raise SystemExit(f"{case} and {other} declare different domains")

    def forget(record: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(forgetting.get(domain, {}).get(atom, atom)
                     for domain, atom in zip(domains, record, strict=True))

    mine, theirs = observations(root, case, scratch), observations(root, other, scratch)
    recorded = tuple(load("records", case))
    rows = [{"record": list(record), "result": result, "read_as": list(forget(record)),
             "result_there": theirs.get(forget(record)), "recorded": record == recorded}
            for record, result in mine.items()]
    read = {forget(record) for record in mine}
    rows += [{"record": None, "result": None, "read_as": list(record), "result_there": result,
              "recorded": False} for record, result in theirs.items() if record not in read]
    return rows


def write(out: str | None, name: str, value: object) -> None:
    if out:
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            json.dump(value, fh, indent=2, sort_keys=True)
            fh.write("\n")


def run(root: str, case: str, spec: dict, scratch: str, out: str | None) -> list[str]:
    """The ways one case differs from its entry in EXPECTED.json."""
    code, report = evaluate(root, case, os.path.join(INPUTS, "records", f"{case}.json"),
                            os.path.join(INPUTS, "expected-pins", f"{case}.json"))
    write(out, f"{case}.json", {"exit_code": code, "report": report})
    got = report.get("result") if code == 0 else None
    print(f"{case}: exit {code}, {got}")
    bad = []
    if got != spec["checker"]:
        bad.append(f"FAIL {case}: expected {spec['checker']}, got exit {code} {report}")
    if "same_as" not in spec:
        return bad
    other = spec["same_as"]["case"]
    rows = match(root, case, spec["same_as"], scratch)
    write(out, f"{case}.observations.json", {"same_as": spec["same_as"], "observations": rows})
    differ = [row for row in rows if row["result"] != row["result_there"]]
    print(f"{case}: {len(rows)} reachable observations, {len(differ)} read differently "
          f"by {other}")
    bad += [f"FAIL {case} against {other}: {row}" for row in differ]
    if [row["read_as"] for row in rows if row["recorded"]] != [load("records", other)]:
        bad.append(f"FAIL {case}: its recorded observation is not read as that of {other}")
    return bad


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checker-root", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    root = os.path.abspath(args.checker_root)
    problems = check(root)
    if problems:
        print("\n".join(problems))
        return 1
    with open(os.path.join(HERE, "EXPECTED.json"), encoding="utf-8") as fh:
        cases = json.load(fh)["general_binding"]["cases"]
    bad: dict[str, list[str]] = {}
    with tempfile.TemporaryDirectory() as scratch:
        for case in sorted(cases):
            differences = run(root, case, cases[case], scratch, args.out)
            if differences:
                bad[case] = differences
    print("\n".join(line for lines in bad.values() for line in lines))
    print(f"cases: {len(cases)}, {len(bad)} differ from EXPECTED.json")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
